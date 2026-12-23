//! `frankenctl verify certificate`: check a certificate made with
//! `--certificate-out` as someone other than the operator who made it
//! (bd-834nr).
//!
//! The signer comes from the auditor's pinned snapshot, never from the bundle
//! or the report. The report is not trusted either: the certificate signs the
//! run's identifiers and the digests of its recorded trace and refusal ledger,
//! so another report does not match.

use super::*;

use frankenengine_engine::non_use_certificate::{
    NON_USE_CERTIFICATE_FILE, NonUseCertificate, NonUseClaimVerdict, USE_CERTIFICATE_FILE,
    UseCertificate,
};
use frankenengine_engine::signature_preimage::SignaturePreimage;
use frankenengine_engine::third_party_verifier::{
    NonUseCertificateClaimBundle, ThirdPartyVerificationReport, VerificationVerdict,
    verify_non_use_certificate_claim,
};

/// The certificate is authentic and says that its claims are not established.
const EXIT_UNCERTIFIED: i32 = 3;
/// A bundle holds six small files. This is far above what a run writes.
const MAX_BUNDLE_BYTES: u64 = 64 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VerifyCertificateArgs {
    bundle: PathBuf,
    report: PathBuf,
    trust: ReplayEvidenceTrustArgs,
    summary: bool,
    output: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct CertificateVerification {
    schema_version: &'static str,
    /// Whether the certificate is what the named signer issued for this run.
    /// It does not say that the claims hold: see `certificate_status`.
    authentic: bool,
    certificate_id: String,
    certificate_status: CertificateStatus,
    claims: Vec<NonUseClaimVerdict>,
    signer_producer_id: String,
    signer_key_id: String,
    trust_snapshot_digest: String,
    verification: ThirdPartyVerificationReport,
}

/// What a run or agent-sandbox report says about its run.
struct ReportedRun {
    trace_id: String,
    decision_id: String,
    policy_id: String,
    refusal_receipt: E8RefusalLedgerReceipt,
    trace: Vec<u8>,
}

pub(super) fn parse(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::VerifyCertificate));
    }
    let mut summary = false;
    let mut values = BTreeMap::new();
    let mut index = 0;
    while index < args.len() {
        let start = index;
        let flag = args[index].as_str();
        match flag {
            "--summary" => summary = true,
            "--bundle"
            | "--report"
            | "--trust-snapshot"
            | "--expected-trust-digest"
            | "--output" => {
                let value = next_arg(args, &mut index, flag)?;
                validate_execution_option(args, start, index)?;
                if values.insert(flag, value).is_some() {
                    return Err(format!("{flag} may be specified only once"));
                }
            }
            _ => return Err(format!("unknown verify certificate flag `{flag}`")),
        }
        index += 1;
    }
    let mut require = |flag: &str| {
        values
            .remove(flag)
            .ok_or_else(|| format!("verify certificate requires {flag}"))
    };
    let args = VerifyCertificateArgs {
        bundle: require("--bundle")?.into(),
        report: require("--report")?.into(),
        trust: ReplayEvidenceTrustArgs {
            snapshot: require("--trust-snapshot")?.into(),
            expected_digest: parse_expected_trust_digest(&require("--expected-trust-digest")?)?,
        },
        summary,
        output: values.remove("--output").map(PathBuf::from),
    };
    Ok(CommandSpec::VerifyCertificate(Box::new(args)))
}

pub(super) fn execute(args: &VerifyCertificateArgs) -> Result<i32, String> {
    let verification = verify(args)?;
    if let Some(path) = &args.output {
        write_json_file(path, &verification)?;
    }
    if args.summary {
        println!("{}", summary(&verification));
    } else {
        print_json(&verification)?;
    }
    Ok(match verification.certificate_status {
        _ if !verification.authentic => verification.verification.exit_code(),
        CertificateStatus::CertifiedWithinAnalyzedScope => 0,
        CertificateStatus::Uncertified => EXIT_UNCERTIFIED,
    })
}

fn verify(args: &VerifyCertificateArgs) -> Result<CertificateVerification, String> {
    let (snapshot, trust_snapshot_digest) = load_pinned_runtime_snapshot(&args.trust)?;
    let run = reported_run(&args.report)?;
    let bundle_files = read_bundle(&args.bundle)?;
    let certificate: NonUseCertificate = bundled(&bundle_files, NON_USE_CERTIFICATE_FILE)?;

    let envelope = &certificate.signature_envelope;
    let trusted_identity = snapshot
        .identities
        .iter()
        .find(|identity| {
            identity.producer_id == envelope.producer_id
                && identity.key_provenance == envelope.key_provenance
                && identity.verification_key == envelope.verification_key
        })
        .cloned()
        .ok_or_else(|| {
            format!(
                "certificate_signer_registered: `{}` with key `{}` is not in the pinned trust \
                 snapshot. A run signs with a one-time key, which nobody can check, unless it was \
                 given a registered identity whose producer id can sign certificates",
                envelope.producer_id, envelope.key_provenance.key_id
            )
        })?;

    let verification = verify_non_use_certificate_claim(&NonUseCertificateClaimBundle {
        trace_id: run.trace_id,
        decision_id: run.decision_id,
        policy_id: run.policy_id,
        trusted_identity: trusted_identity.clone(),
        bundle_files: bundle_files.clone(),
        refusal_receipt: run.refusal_receipt,
        recorded_trace_bytes: Some(run.trace),
    });
    let authentic = verification.verdict == VerificationVerdict::Verified;
    if authentic {
        // The snapshot's epoch, not the one the signature names: a retired key
        // can name any.
        let registry = snapshot
            .to_runtime_registry()
            .map_err(|error| format!("invalid signer trust registry: {error}"))?;
        let use_certificate: UseCertificate = bundled(&bundle_files, USE_CERTIFICATE_FILE)?;
        for (envelope, signed) in [
            (envelope, certificate.preimage_bytes()),
            (
                &use_certificate.signature_envelope,
                use_certificate.preimage_bytes(),
            ),
        ] {
            registry
                .verify_detached(envelope, &signed, snapshot.current_epoch)
                .map_err(|error| {
                    format!(
                        "certificate_signer_active: the pinned trust snapshot is for epoch {}: \
                         {error}",
                        snapshot.current_epoch.as_u64()
                    )
                })?;
        }
    }
    Ok(CertificateVerification {
        schema_version: FRANKENCTL_SCHEMA_VERSION,
        authentic,
        certificate_id: certificate.certificate_id,
        certificate_status: certificate.certificate_status,
        claims: certificate.claims,
        signer_producer_id: trusted_identity.producer_id,
        signer_key_id: trusted_identity.key_provenance.key_id,
        trust_snapshot_digest,
        verification,
    })
}

fn bundled<T: DeserializeOwned>(
    files: &BTreeMap<String, Vec<u8>>,
    name: &str,
) -> Result<T, String> {
    let bytes = files
        .get(name)
        .ok_or_else(|| format!("the bundle has no `{name}`"))?;
    serde_json::from_slice(bytes).map_err(|error| format!("failed to parse `{name}`: {error}"))
}

/// Every file in the directory. The verifier refuses one that `repro.lock`
/// does not list.
fn read_bundle(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let failed = |error: io::Error| format!("failed to read bundle `{}`: {error}", dir.display());
    let mut files = BTreeMap::new();
    let mut left = MAX_BUNDLE_BYTES;
    for entry in fs::read_dir(dir).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // Not `path.is_file()`: a link could name a file outside the bundle.
        if !entry.file_type().map_err(failed)?.is_file() {
            return Err(format!("the bundle entry `{name}` is not a regular file"));
        }
        let mut bytes = Vec::new();
        fs::File::open(entry.path())
            .and_then(|file| file.take(left + 1).read_to_end(&mut bytes))
            .map_err(failed)?;
        left = left
            .checked_sub(bytes.len() as u64)
            .ok_or_else(|| format!("the bundle holds more than {MAX_BUNDLE_BYTES} bytes"))?;
        files.insert(name, bytes);
    }
    Ok(files)
}

fn reported_run(path: &Path) -> Result<ReportedRun, String> {
    let report: serde_json::Value = load_json_file(path)?;
    // An agent-sandbox report keeps the run under `replay`.
    let run = report.get("replay").unwrap_or(&report);
    let missing = |field: &str| {
        format!(
            "`{}` has no `{field}`: give the report of a run made with --data-contract and \
             --certificate-out",
            path.display()
        )
    };
    let text = |field: &str| {
        run.get(field)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| missing(field))
    };
    let receipt = report
        .get("e8_preflight_receipt")
        .ok_or_else(|| missing("e8_preflight_receipt"))?;
    let trace = run
        .pointer("/replay_input/randomness_transcript")
        .ok_or_else(|| missing("replay_input.randomness_transcript"))?;
    let unreadable =
        |error: serde_json::Error| format!("failed to parse `{}`: {error}", path.display());
    Ok(ReportedRun {
        trace_id: text("trace_id")?,
        decision_id: text("decision_id")?,
        policy_id: text("policy_id")?,
        refusal_receipt: serde_json::from_value(receipt.clone()).map_err(unreadable)?,
        trace: serde_json::to_vec(trace).map_err(unreadable)?,
    })
}

fn summary(verification: &CertificateVerification) -> String {
    let mut lines = vec![format!(
        "{}, {} (signed by {})",
        if verification.authentic {
            "authentic"
        } else {
            "NOT AUTHENTIC"
        },
        verification.certificate_status,
        verification.signer_producer_id
    )];
    if verification.authentic {
        lines.extend(
            verification
                .claims
                .iter()
                .map(|claim| format!("  {}: {}", claim.claim_id, claim.evaluation)),
        );
    }
    let failed = verification.verification.checks.iter();
    lines.extend(
        failed
            .filter(|check| !check.passed)
            .map(|check| format!("  failed {}: {}", check.name, check.detail)),
    );
    lines.join("\n")
}

pub(super) fn usage() -> String {
    [
        "verify certificate usage:",
        "  frankenctl verify certificate --bundle <dir> --report <report.json>",
        "      --trust-snapshot <public-trust.json> --expected-trust-digest <sha256>",
        "      [--summary] [--output <verification.json>]",
        "",
        "notes:",
        "  Checks a bundle that `run` or `agent-sandbox` wrote for --certificate-out:",
        "  both signatures, that no file changed after signing, and that the",
        "  certificate belongs to the run in --report. The signer must be in the pinned",
        "  snapshot, which you get from the operator through a separate channel. A",
        "  key that the bundle or the report names proves nothing.",
        "  Only the producer id `franken-engine.e8-certifier`, alone or followed by",
        "  `:<name>`, can sign certificates. Make its key with",
        "  `frankenctl evidence init --producer-id franken-engine.e8-certifier:<name>`",
        "  and give it to the run with --evidence-key-file. Any other run signs",
        "  with a one-time key, and this command refuses its certificate.",
        "  The snapshot must be the one for the run's epoch.",
        "  This does not check the rest of the report. `replay run` does.",
        "  Exit 0: authentic, and every claim holds within the analyzed scope.",
        "  Exit 3: authentic, but the certificate says `uncertified`; read its",
        "  claims. Exit 25: a check failed. Exit 2: an input or signer was refused.",
    ]
    .join("\n")
}
