use anyhow::Result;
use async_stream::stream;

use crate::proto::generated::protect::control::v1::{
    MonitorZoneKernelEventReply, MonitorZoneKernelEventRequest, ZoneKernelEventStreamStop,
    ZoneKernelEventStreamUpdate, ZoneKernelSyscallSource, ZoneState,
    control_service_client::ControlServiceClient,
    monitor_zone_kernel_event_request::{self as zk_req},
    watch_events_reply::Event,
    zone_kernel_event_stream_update,
};
use edera_client::{client::ControlClientProvider, dial::ControlDialAddress, events::EventStream};

mod zone_creation_watcher;
use log::{debug, error, info, warn};
use std::collections::HashMap;
use tokio::{
    sync::{mpsc, watch},
    task::{JoinHandle, JoinSet},
};
use tokio_stream::{Stream, StreamExt, wrappers::BroadcastStream};
use tonic::{Streaming, transport::Channel};

mod edera_client;
mod enabled_syscalls;

const DAEMON_SOCKET: &str = "unix:///var/lib/edera/protect/daemon.socket";

struct PumpHandle {
    zone_pump_handle: Option<JoinHandle<()>>,
    cancel_tx: Option<watch::Sender<bool>>,
}

impl PumpHandle {
    pub fn new(zone_pump_handle: JoinHandle<()>, cancel_tx: watch::Sender<bool>) -> Self {
        PumpHandle {
            zone_pump_handle: Some(zone_pump_handle),
            cancel_tx: Some(cancel_tx),
        }
    }

    pub async fn turn_off(&mut self) {
        if let Some(cancel) = self.cancel_tx.take() {
            let _ = cancel.send(true);
        }

        if let Some(handle) = self.zone_pump_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for PumpHandle {
    fn drop(&mut self) {
        if let Some(handle) = self.zone_pump_handle.take() {
            handle.abort();
        }
    }
}

pub struct Client {
    zone_watch_handle: Option<JoinHandle<()>>,
    zone_pump_handles: HashMap<String, PumpHandle>,
    socket_client: Option<ControlServiceClient<Channel>>,
    pub mirror_syscalls: bool,
}

impl Drop for Client {
    fn drop(&mut self) {
        if !self.zone_pump_handles.is_empty() {
            info!("terminating zone pumps...");

            for (_zone_id, mut handle) in self.zone_pump_handles.drain() {
                tokio::task::spawn(async move {
                    handle.turn_off().await;
                });
            }
        }

        if let Some(watch_handle) = self.zone_watch_handle.take() {
            debug!("zone watch handle terminating...");
            watch_handle.abort();
        }
    }
}

/// Whether the plugin sends zones a syscall list at all. Off as a stop-gap: a zone given any
/// explicit list stops reporting events after a short burst, with no error (reproduced on
/// EderaON 1.13.4 KVM, and on Edera 1.13.5 in AKS; see docs/design/zone-process-tracking.md).
/// Until protect fixes that, every zone gets an empty list and uses its own default set, in
/// mirror mode too. Turn this back on once supported protect versions apply lists correctly.
const SEND_SYSCALL_LISTS: bool = false;

/// The syscall list actually sent to a zone for the requested one (`None` = zone default).
fn syscalls_to_send(requested: Option<Vec<u32>>) -> Vec<u32> {
    if SEND_SYSCALL_LISTS {
        requested.unwrap_or_default()
    } else {
        Vec::new()
    }
}

impl Client {
    pub fn new() -> Client {
        Client {
            zone_watch_handle: None,
            zone_pump_handles: HashMap::new(),
            socket_client: None,
            mirror_syscalls: false,
        }
    }

    pub async fn run(
        mut self,
        sender: mpsc::UnboundedSender<MonitorZoneKernelEventReply>,
        mut resub_rx: mpsc::Receiver<String>,
        zone_exit_tx: mpsc::UnboundedSender<String>,
    ) -> Result<()> {
        let connection: ControlDialAddress = DAEMON_SOCKET.to_string().parse()?;

        let local_client = ControlClientProvider::dial(connection).await?;
        self.socket_client = Some(local_client.clone());

        debug!("starting zone watcher");
        let z_watcher = zone_creation_watcher::ZoneWatcher {};
        let (zone_results, zone_watch_handle) = z_watcher.watch(local_client).await?;
        self.zone_watch_handle = Some(zone_watch_handle);

        let mut zone_results_stream = BroadcastStream::new(zone_results);

        info!("waiting for zones");
        loop {
            tokio::select! {
                msg = zone_results_stream.next() => {
                    match msg {
                        Some(Ok(zone)) => {
                            self.start_zone_pump(zone.clone(), sender.clone(), zone_exit_tx.clone()).await?;
                        }
                        Some(Err(e)) => eprintln!("Error: {}", e),
                        None => {
                            info!("Zone results stream ended");
                            break;
                        }
                    }
                }
                resub_req = resub_rx.recv() => {
                    match resub_req {
                        Some(zone_id) => {
                            info!("Processing resubscribe request for zone {}", zone_id);
                            if let Err(e) = self.resubscribe_zone(&zone_id, sender.clone(), zone_exit_tx.clone()).await {
                                error!("Failed to resubscribe zone {}: {}", zone_id, e);
                            }
                        }
                        None => {
                            info!("Resubscribe channel closed");
                            break;
                        }
                    }
                }
            }
        }
        debug!("done waiting");
        Ok(())
    }

    /// Resubscribe to kernel events for a specific zone.
    /// This stops the existing stream and starts a new one.
    /// Can be useful if the event system needs to be reinitialized for a zone
    /// (due to CPU hotplugging invalidating results, etc etc)
    async fn resubscribe_zone(
        &mut self,
        zone_id: &str,
        sender: mpsc::UnboundedSender<MonitorZoneKernelEventReply>,
        zone_exit_tx: mpsc::UnboundedSender<String>,
    ) -> Result<()> {
        debug!("Resubscribing to zone {}", zone_id);

        // Stop existing pump if it exists
        if let Some(mut handle) = self.zone_pump_handles.remove(zone_id) {
            info!("Stopping existing pump for zone {}", zone_id);
            handle.turn_off().await;
        }

        // Start new pump
        self.start_zone_pump(zone_id.to_string(), sender, zone_exit_tx)
            .await
    }

    /// Start a pump for a specific zone
    async fn start_zone_pump(
        &mut self,
        zone_id: String,
        sender: mpsc::UnboundedSender<MonitorZoneKernelEventReply>,
        zone_exit_tx: mpsc::UnboundedSender<String>,
    ) -> Result<()> {
        // Consistency check: should never hit this
        if self.zone_pump_handles.contains_key(&zone_id) {
            warn!(
                "Pump already exists for zone {}, skipping duplicate",
                zone_id
            );
            return Ok(());
        }

        let (cancel_tx, cancel_rx) = watch::channel::<bool>(false);
        let done_cancel = cancel_tx.clone();
        let zone_id_local = zone_id.clone();

        let enabled_syscalls = if self.mirror_syscalls {
            info!("mirroring syscalls enabled on host");
            // This assumes falco is running and has already created its `interesting_syscalls` eBPF map
            // on the host, which contains the list of syscall IDs its rules engine cares about,
            // based on loaded rules. This also assumes the process loading us (e.g. falco)
            // has RO `/proc` permissions on the host.
            //
            // By the time falco has finished plugin init and we see zones, the map we scan to get this
            // info should be there.
            //
            // The mirrored set is added to our default set rather than sent alone; see
            // `mirror_mode_syscalls`.
            let res = enabled_syscalls::read_enabled_syscalls().ok();

            if res.is_none() {
                // if we failed to read the map, fall back on our default set
                warn!(
                    "could not read falco's enabled syscalls eBPF map, is the modern eBPF host driver enabled?"
                )
            }
            let mirrored = enabled_syscalls::mirror_mode_syscalls(res);
            if !SEND_SYSCALL_LISTS {
                warn!(
                    "mirror_host_syscalls: read {} syscalls from Falco's map but not sending them to zone {}: \
                     zones currently stop reporting events when given a syscall list (protect zone bug), \
                     so zones use their default set",
                    mirrored.len(),
                    zone_id
                );
            }
            Some(mirrored)
        } else {
            // Send no list: zones then use their own default set. Sending a list makes some
            // zones stop reporting events (seen on Protect 1.13.5; see
            // docs/design/zone-process-tracking.md), and zones without process exit in their
            // default set are covered by the thread table's idle purge.
            None
        };

        // Get the stored client and sender
        let client = self
            .socket_client
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Client not initialized - run() must be called first"))?
            .clone();

        let zone_pump_handle = tokio::spawn(async move {
            debug!("starting zone event pump for zone {}", zone_id_local);
            let mut res = Self::run_syscall_stream(
                client,
                sender,
                enabled_syscalls,
                zone_id_local.clone(),
                cancel_rx,
                zone_exit_tx,
            )
            .await
            .expect("should happen");
            debug!("waiting for zone event pump stream to terminate");
            res.join_next().await;
            let _ = done_cancel.send(true);
            debug!("zone event pump stream terminated");
        });

        debug!("pushing handle for zone {}", zone_id);
        self.zone_pump_handles
            .insert(zone_id, PumpHandle::new(zone_pump_handle, cancel_tx));

        Ok(())
    }

    /// The request that opens a zone's kernel event stream. An empty `syscalls` asks the zone
    /// for its default set. Daemons up to Protect v1.13.x ignore `source` and always use the
    /// zone's default set.
    fn syscall_stream_request(zone_id: &str, syscalls: Vec<u32>) -> MonitorZoneKernelEventRequest {
        MonitorZoneKernelEventRequest {
            zone_id: zone_id.to_string(),
            request: Some(zk_req::Request::Update(ZoneKernelEventStreamUpdate {
                source: Some(zone_kernel_event_stream_update::Source::Syscalls(
                    ZoneKernelSyscallSource {
                        enabled_syscalls: syscalls,
                    },
                )),
            })),
        }
    }

    async fn run_syscall_stream(
        mut client: ControlServiceClient<Channel>,
        handler: mpsc::UnboundedSender<MonitorZoneKernelEventReply>,
        enabled_syscalls: Option<Vec<u32>>,
        zone_id: String,
        cancel_rx: watch::Receiver<bool>,
        zone_exit_tx: mpsc::UnboundedSender<String>,
    ) -> Result<JoinSet<()>> {
        debug!("listening for kernel events from zone {}", zone_id);
        let event = Self::syscall_stream_request(&zone_id, syscalls_to_send(enabled_syscalls));
        let stream = Self::input_stream_kernel_events(event, cancel_rx);

        debug!("built stream");
        let output = client
            .monitor_zone_kernel_events(stream)
            .await?
            .into_inner();

        debug!("sent initial req");
        let events = EventStream::open(client.clone()).await.inspect_err(|_| {
            error!("Error connecting to event stream!");
        })?;

        let mut set = JoinSet::new();
        set.spawn(async move {
            if let Err(e) = Self::emit_events(output, handler).await {
                error!("error emitting events: {e}")
            }
        });
        set.spawn(async move {
            let _ = Self::zone_exit_hook(zone_id.clone(), events).await;
            let _ = zone_exit_tx.send(zone_id.clone());
            debug!("zone exit hook fired");
        });
        Ok(set)
    }

    async fn emit_events(
        mut stream: Streaming<MonitorZoneKernelEventReply>,
        handler: mpsc::UnboundedSender<MonitorZoneKernelEventReply>,
    ) -> Result<()> {
        while let Some(reply) = stream.next().await {
            let reply = reply?;
            handler.send(reply)?;
        }
        debug!("sent initial req, bailed from emit loop");
        Ok(())
    }

    fn input_stream_kernel_events(
        initial: MonitorZoneKernelEventRequest,
        mut cancel_rx: watch::Receiver<bool>,
    ) -> impl Stream<Item = MonitorZoneKernelEventRequest> {
        let stream = stream! {
            // save our stop event here.
            let term = MonitorZoneKernelEventRequest {
                zone_id: initial.zone_id.clone(),
                request: Some(zk_req::Request::Stop(ZoneKernelEventStreamStop{})),
            };

            yield initial;

            // Wait for "true" to be pushed, or the channel to close with Err().
            // Either way, carry on and stop.
            let _ = cancel_rx.wait_for(|cancelled| *cancelled).await;

            debug!("yielding stop event");
            // Yield the stop event when cancelled
            yield term;
        };

        stream
    }

    pub async fn zone_exit_hook(id: String, events: EventStream) -> Option<i32> {
        let mut stream = events.subscribe();
        while let Ok(event) = stream.recv().await {
            let Event::ZoneChanged(changed) = event else {
                continue;
            };
            let Some(zone) = changed.zone else {
                continue;
            };

            let Some(status) = zone.status else {
                continue;
            };

            if zone.id != id {
                continue;
            }

            if let Some(exit_status) = status.exit_status {
                return Some(exit_status.code);
            }

            let state = status.state();
            if state == ZoneState::Destroying || state == ZoneState::Destroyed {
                return Some(10);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    /// The update message as Protect v1.13.x daemons decode it: only the old top-level
    /// `enabled_syscalls` field (tag 2). An empty list there means "use the zone's default".
    #[derive(Clone, PartialEq, ::prost::Message)]
    struct LegacyUpdate {
        #[prost(uint32, repeated, tag = "2")]
        enabled_syscalls: Vec<u32>,
    }

    fn update_of(request: MonitorZoneKernelEventRequest) -> ZoneKernelEventStreamUpdate {
        let Some(zk_req::Request::Update(update)) = request.request else {
            panic!("expected an update request");
        };
        update
    }

    // Released daemons must see no list, so zones keep their default set: on Protect 1.13.5
    // a zone given any list stops reporting events.
    #[test]
    fn released_daemons_see_no_syscall_list() {
        for syscalls in [Vec::new(), enabled_syscalls::default_zone_syscalls()] {
            let update = update_of(Client::syscall_stream_request("zone", syscalls));
            let legacy = LegacyUpdate::decode(update.encode_to_vec().as_slice()).unwrap();
            assert!(legacy.enabled_syscalls.is_empty());
        }
    }

    // Newer daemons read `source`: an empty list there asks for the zone's default set, and
    // mirror mode's list is passed through unchanged.
    #[test]
    fn newer_daemons_get_the_list_in_source() {
        let update = update_of(Client::syscall_stream_request("zone", Vec::new()));
        assert_eq!(
            update.source,
            Some(zone_kernel_event_stream_update::Source::Syscalls(
                ZoneKernelSyscallSource {
                    enabled_syscalls: Vec::new()
                }
            ))
        );

        let mirrored = enabled_syscalls::mirror_mode_syscalls(None);
        let update = update_of(Client::syscall_stream_request("zone", mirrored.clone()));
        assert_eq!(
            update.source,
            Some(zone_kernel_event_stream_update::Source::Syscalls(
                ZoneKernelSyscallSource {
                    enabled_syscalls: mirrored
                }
            ))
        );
    }

    // Stop-gap: no list reaches a zone, not even mirror mode's, while SEND_SYSCALL_LISTS is off.
    #[test]
    fn no_syscall_list_is_sent_while_lists_are_off() {
        let mirrored = enabled_syscalls::mirror_mode_syscalls(None);
        assert!(!mirrored.is_empty());
        for requested in [None, Some(Vec::new()), Some(mirrored)] {
            let sent = syscalls_to_send(requested);
            assert!(sent.is_empty());
            let update = update_of(Client::syscall_stream_request("zone", sent));
            let legacy = LegacyUpdate::decode(update.encode_to_vec().as_slice()).unwrap();
            assert!(legacy.enabled_syscalls.is_empty());
            assert_eq!(
                update.source,
                Some(zone_kernel_event_stream_update::Source::Syscalls(
                    ZoneKernelSyscallSource {
                        enabled_syscalls: Vec::new()
                    }
                ))
            );
        }
    }
}
