//! Counters of the messages sent to agents.

use gosentra_proto::secure::{Counters, LOCAL_MAX};
use gosentra_store::StoreError;

use crate::directory::{Agent, AgentDirectory};

/// Numbers the messages of one session, higher than those of every earlier
/// session of the agent.
pub(crate) struct TxCounter<'a> {
    agents: &'a AgentDirectory,
    agent: &'a Agent,
    /// Reserved with the first message, because it costs a disk write.
    reserved: Option<Counters>,
}

impl<'a> TxCounter<'a> {
    pub(crate) fn new(agents: &'a AgentDirectory, agent: &'a Agent) -> TxCounter<'a> {
        TxCounter {
            agents,
            agent,
            reserved: None,
        }
    }

    /// The `(global, local)` pair of the next message.
    pub(crate) async fn next(&mut self) -> Result<(u32, u16), StoreError> {
        let counters = match &mut self.reserved {
            Some(counters) if counters.local < LOCAL_MAX => counters,
            used_up => {
                let global = self.agents.reserve_tx_global(self.agent).await?;
                used_up.insert(Counters { global, local: 0 })
            }
        };
        Ok(counters.next())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use time::OffsetDateTime;

    use super::*;
    use crate::directory::tests::{directory, token};

    #[tokio::test]
    async fn counter_rolls_over_to_a_new_reservation() {
        let (_dir, store, agents) = directory().await;
        let text = token(&store, None).await;
        agents.enroll(Some(&text), "web01").await.unwrap();
        let agent = agents.get("001").unwrap();
        let mut counter = TxCounter::new(&agents, &agent);

        let (global, local) = counter.next().await.unwrap();
        assert_eq!(local, 1);
        for local in 2..=9997 {
            assert_eq!(counter.next().await.unwrap(), (global, local));
        }
        // Another session is far ahead by now, so counting on from `global`
        // would not do.
        let tomorrow = OffsetDateTime::now_utc() + Duration::from_secs(86_400);
        let other = store.reserve_tx_global("001", tomorrow).await.unwrap();
        assert_eq!(counter.next().await.unwrap(), (other + 1, 1));
        assert_eq!(counter.next().await.unwrap(), (other + 1, 2));
    }
}
