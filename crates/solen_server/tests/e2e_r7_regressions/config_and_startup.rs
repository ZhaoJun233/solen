use super::{Fixture, answer, options, stop, turn};
use crate::support::{VirtualClock, spawn_router, sse_response};
use axum::Router;
use solen_engine::TurnOutcome;
use solen_server::prepare_server_with_storage_options;
use std::{sync::Arc, time::Duration};
use tokio::sync::Notify;

#[tokio::test]
async fn daemon_rejects_negative_idle_threshold_before_opening_storage() {
    let mut fixture = Fixture::new(|_, _| answer("ok")).await;
    for seconds in [-1, -100] {
        fixture.config.engine.actor_idle_evict_secs = seconds;
        let error = prepare_server_with_storage_options(
            &fixture.config,
            Arc::new(VirtualClock::new(10000)),
            options(),
        )
        .await
        .err()
        .expect("rejected");
        assert!(
            error.to_string().contains("actor_idle_evict_secs"),
            "{error}"
        );
        assert_eq!(
            std::fs::read_dir(&fixture.config.storage.data_dir)
                .expect("root")
                .count(),
            0
        );
    }
}

#[tokio::test]
async fn running_turn_survives_idle_reaper_even_at_zero() {
    for seconds in [0, 900] {
        let mut fixture = Fixture::new(|_, _| answer("unused")).await;
        fixture.config.engine.actor_idle_evict_secs = seconds;
        let reached = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let (signal, wait) = (reached.clone(), resume.clone());
        let (url, task) = spawn_router(Router::new().fallback(move || async move {
            signal.notify_one();
            wait.notified().await;
            sse_response(answer("ok"))
        }))
        .await;
        fixture.config.providers.first_mut().expect("mock").base_url = url;
        let server = fixture.start().await;
        let check = async {
            tokio::time::timeout(Duration::from_secs(5), reached.notified())
                .await
                .expect("request");
            assert_eq!(server.engine().reap_idle_actors().await, 0);
            assert_eq!(server.engine().active_actor_count(), 1);
            resume.notify_one();
        };
        let (outcome, ()) = tokio::join!(turn(&server), check);
        assert!(matches!(outcome, TurnOutcome::Replied { .. }));
        stop(server).await;
        task.abort();
    }
}
