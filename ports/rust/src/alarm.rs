//! One timer for the limits of a connection, one after the other.

use std::future::poll_fn;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::task::coop::unconstrained;
use tokio::time::{Instant, Sleep, sleep_until};

/// To set a timer and to take it back costs more than most waits. This one stays set when a wait
/// ends in time. If it rings before the limit of a later wait, it is set again.
#[derive(Debug, Default)]
pub struct Alarm {
    timer: Option<Pin<Box<Sleep>>>,
    /// Who hears the timer. Without a new listener there is no need to ask it before it rings.
    listener: Option<Waker>,
}

impl Alarm {
    /// Is ready once `deadline` has passed.
    pub fn poll_until(&mut self, cx: &mut Context<'_>, deadline: Instant) -> Poll<()> {
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(sleep_until(deadline)));
        if timer.deadline() > deadline {
            timer.as_mut().reset(deadline);
            self.listener = None;
        }
        loop {
            let heard = self.listener.as_ref();
            if heard.is_some_and(|listener| listener.will_wake(cx.waker())) && !timer.is_elapsed() {
                return Poll::Pending;
            }
            // A task that has used up its budget would not be heard.
            if pin!(unconstrained(timer.as_mut())).poll(cx).is_pending() {
                self.listener = Some(cx.waker().clone());
                return Poll::Pending;
            }
            self.listener = None;
            if timer.deadline() >= deadline {
                return Poll::Ready(());
            }
            timer.as_mut().reset(deadline);
        }
    }

    /// Runs `work` for at most `limit`. Returns `None` if it takes longer.
    pub async fn within<T>(&mut self, limit: Duration, work: impl Future<Output = T>) -> Option<T> {
        let mut work = pin!(work);
        let mut deadline = None;
        poll_fn(|cx| {
            if let Poll::Ready(result) = work.as_mut().poll(cx) {
                return Poll::Ready(Some(result));
            }
            let deadline = *deadline.get_or_insert_with(|| Instant::now() + limit);
            ready!(self.poll_until(cx, deadline));
            Poll::Ready(None)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use super::*;

    async fn rings_after(alarm: &mut Alarm, seconds: u64) {
        let start = Instant::now();
        let limit = Duration::from_secs(seconds);
        assert_eq!(alarm.within(limit, pending::<()>()).await, None);
        let took = start.elapsed();
        assert!(
            took >= limit && took < limit + Duration::from_millis(5),
            "{took:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn every_wait_has_its_own_limit() {
        let mut alarm = Alarm::default();
        let quick = |time| tokio::time::sleep(Duration::from_secs(time));
        rings_after(&mut alarm, 30).await;
        rings_after(&mut alarm, 30).await;
        // Later limits after waits that ended in time, and then an earlier one.
        for _ in 0..50 {
            assert!(
                alarm
                    .within(Duration::from_secs(30), quick(7))
                    .await
                    .is_some()
            );
            assert!(
                alarm
                    .within(Duration::from_secs(300), quick(50))
                    .await
                    .is_some()
            );
        }
        rings_after(&mut alarm, 300).await;
        assert!(
            alarm
                .within(Duration::from_secs(300), quick(1))
                .await
                .is_some()
        );
        rings_after(&mut alarm, 2).await;
        rings_after(&mut alarm, 0).await;
    }

    #[tokio::test(start_paused = true)]
    async fn another_task_can_take_over_the_wait() {
        let mut alarm = Alarm::default();
        let limit = Duration::from_secs(30);
        assert!(
            alarm
                .within(limit, tokio::task::yield_now())
                .await
                .is_some()
        );
        let other = tokio::spawn(async move { rings_after(&mut alarm, 30).await });
        other.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_never_rests_hears_it() {
        let mut alarm = Alarm::default();
        let busy = async {
            loop {
                tokio::task::consume_budget().await;
                tokio::time::advance(Duration::from_millis(1)).await;
            }
        };
        assert_eq!(alarm.within(Duration::from_secs(1), busy).await, None::<()>);
    }
}
