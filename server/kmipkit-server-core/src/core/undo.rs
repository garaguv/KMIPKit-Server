//! The undo of a batch (KMIP 2.1, section 9.6, *Batch Error Continuation
//! Option* *Undo*): what can be undone, and how (decision 0024).

use kmipkit::s2c::Refusal;
use kmipkit::spec::{Operation, Tag};
use kmipkit_plugin::RequestId;

use super::{Core, catalogue_refusal};
use crate::door::{Step, Way};
use crate::store::{AuditLine, StoreError};

impl Core {
    /// Whether every item of `operation` can be undone: it changes
    /// nothing, or what it changes is of the catalogue alone, where the
    /// object is put back as it was. What reaches the backend cannot be
    /// taken back: a key that was made, given or destroyed, a state or an
    /// attribute the backend keeps.
    pub(super) fn can_undo(&self, operation: Operation) -> bool {
        let keeps = &self.gate.capabilities().keeps;
        match operation {
            Operation::GetAttributes
            | Operation::GetAttributeList
            | Operation::Locate
            | Operation::Check
            | Operation::GetUsageAllocation => true,
            Operation::Activate | Operation::Deactivate | Operation::Revoke => !self.keeps_state(),
            Operation::AddAttribute
            | Operation::ModifyAttribute
            | Operation::SetAttribute
            | Operation::AdjustAttribute
            | Operation::DeleteAttribute => keeps.iter().all(|tag| *tag == Tag::State),
            _ => false,
        }
    }

    /// Puts back every object the items of a request changed, the last
    /// change first, in one transaction with a line of the audit trail
    /// for each: all of it or nothing. An object that is no longer as the
    /// batch left it is not written over, and then nothing is undone.
    pub(super) fn undo_steps(
        &self,
        (tenant, client): (&str, &str),
        user: Option<&str>,
        door: Way,
        request: RequestId,
        steps: &[Step],
    ) -> Result<(), Refusal> {
        if steps.is_empty() {
            return Ok(());
        }
        let undone = self.transact(|tx| {
            for step in steps.iter().rev() {
                let id = &step.after.id;
                let stored = tx.object(tenant, id)?.ok_or(StoreError::NotFound)?;
                if stored.object != step.after || tx.journal_open_on(tenant, id)?.is_some() {
                    return Err(StoreError::Conflict);
                }
                tx.replace_object(tenant, stored.version, &step.before)?;
                tx.audit(
                    tenant,
                    &[AuditLine {
                        request,
                        client: Some(client.to_owned()),
                        user: user.map(str::to_owned),
                        door: Some(door.text().to_owned()),
                        operation: format!("undo: {}", step.operation),
                        object: Some(id.clone()),
                        outcome: Some("success".to_owned()),
                    }],
                )?;
            }
            Ok(())
        });
        undone.map_err(|error| {
            log::error!("the undo of a batch: {error}");
            match error {
                StoreError::Conflict | StoreError::NotFound | StoreError::NameTaken => {
                    catalogue_refusal("an object changed since the batch changed it")
                }
                _ => catalogue_refusal("the catalogue is not available"),
            }
        })
    }
}
