//! Mutually authenticated elevated apply broker.

mod input;
mod protocol;
mod trust;

use crate::error::CliError;
use anyhow::{Result, anyhow};
use baselineops_domain::{ExitCode, PlanV3};
use baselineops_windows::ipc::NamedPipeClient;
use baselineops_windows::{BrokerMessage, ElevatedLaunchResult, PlatformError, ReplayNonceCache};
use std::{
    io::{BufRead as _, Write as _},
    thread,
    time::{Duration, Instant},
};

pub(super) fn run(plan: &PlanV3, preapproved_digest: Option<&str>) -> Result<ExitCode> {
    // Size-check the proposal before the elevation prompt, not at first send.
    let profile_source = input::load_profile_source(plan)?;
    crate::protocol::ensure_proposal_fits(protocol::proposal_payload(plan, &profile_source))?;
    let mut exchange = trust::start_worker(plan)?;
    let (response, approval) =
        approve_proposal(&mut exchange, plan, &profile_source, preapproved_digest)?;
    protocol::finish(exchange, &response, &approval)
}

/// Shows the plan the worker derived and binds the operator's approval to its digest.
fn approve_proposal(
    exchange: &mut WorkerExchange,
    plan: &PlanV3,
    profile_source: &str,
    preapproved_digest: Option<&str>,
) -> Result<(WorkerProposal, BrokerMessage)> {
    let (response, proposal_nonce) = protocol::propose(exchange, plan, profile_source)?;
    super::print_json(
        &serde_json::json!({"status":"proposal","digest":response.digest,"plan":response.plan}),
    )?;
    let approval = protocol::approval_request(
        &exchange.pipe_name,
        &response,
        proposal_nonce,
        &approval_digest(preapproved_digest)?,
    )?;
    Ok((response, approval))
}

pub(super) struct WorkerExchange {
    pub(super) client: NamedPipeClient,
    pub(super) replays: ReplayNonceCache,
    pub(super) pipe_name: String,
    pub(super) launch: WorkerLaunch,
    /// When the elevation was requested, just before the worker started.
    pub(super) started: Instant,
}

pub(super) type WorkerLaunch = thread::JoinHandle<Result<ElevatedLaunchResult, PlatformError>>;

impl WorkerExchange {
    fn worker_exit(self) -> Result<ExitCode> {
        let launched = self
            .launch
            .join()
            .map_err(|_| anyhow!("elevation launcher panicked"))??;
        Ok(crate::protocol::map_worker_exit_status(&launched.status))
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct WorkerProposal {
    pub(super) plan: PlanV3,
    pub(super) digest: String,
}

fn connect(name: &str, launch: WorkerLaunch) -> Result<(NamedPipeClient, WorkerLaunch)> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let selected = crate::protocol::select_startup_poll(
            NamedPipeClient::connect(name),
            launch.is_finished(),
            Instant::now() < deadline,
        );
        match selected {
            crate::protocol::StartupPoll::Connected(client) => return Ok((client, launch)),
            crate::protocol::StartupPoll::LauncherFinished => {
                return Err(crate::protocol::early_worker_completion_error(
                    launch.join(),
                ));
            }
            crate::protocol::StartupPoll::Retry => thread::sleep(Duration::from_millis(50)),
            crate::protocol::StartupPoll::ConnectionFailed(error) => {
                return Err(anyhow!(error));
            }
        }
    }
}

fn approval_digest(provided: Option<&str>) -> Result<String> {
    if let Some(value) = provided {
        return Ok(value.to_owned());
    }
    eprint!("Approve this exact worker digest to continue (leave blank to cancel): ");
    std::io::stderr().flush()?;
    let mut value = String::new();
    std::io::stdin().lock().read_line(&mut value)?;
    let value = value.trim().to_owned();
    if value.is_empty() {
        return Err(CliError::Cancelled("worker proposal was not approved".into()).into());
    }
    Ok(value)
}
