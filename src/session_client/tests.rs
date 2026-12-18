use super::*;
use tokio::time::Instant;

#[tokio::test(start_paused = true)]
async fn poll_backoff_caps_at_eight_seconds_and_pending_resets_it() {
    let mut previous = Instant::now();
    let mut waits = Vec::new();
    let result = wait_for_token(async || {
        let now = Instant::now();
        waits.push((now - previous).as_secs());
        previous = now;
        match waits.len() {
            5 => Ok(None),
            7 => Ok(Some(Zeroizing::new("a".repeat(64)))),
            _ => Err(Temporary("retry")),
        }
    })
    .await;
    assert!(result.is_ok());
    assert_eq!(waits, [2, 2, 4, 8, 8, 2, 2]);
}

#[tokio::test(start_paused = true)]
async fn poll_retries_cannot_extend_the_deadline_even_during_a_request() {
    let start = Instant::now();
    let mut attempts = 0;
    let result = wait_for_token(async || {
        attempts += 1;
        tokio::time::sleep(Duration::from_secs(11)).await;
        Err(Temporary("retry"))
    })
    .await;
    assert!(matches!(result, Err(Denied)));
    assert!(attempts > 1);
    assert_eq!(start.elapsed(), Duration::from_secs(300));
}

#[tokio::test(start_paused = true)]
async fn permanent_errors_and_denials_stop_at_once() {
    for denied in [true, false] {
        let mut attempts = 0;
        let result = wait_for_token(async || {
            attempts += 1;
            if denied {
                Err(Denied)
            } else {
                Err(Failed("invalid response"))
            }
        })
        .await;
        assert!(result.is_err());
        assert_eq!(attempts, 1);
    }
}
