use super::catalog;
use super::signer::{canonical_x500_subject, verify_certificate_identity};
use crate::{PlatformError, SignerSpkiSha256};
use std::marker::PhantomData;
use std::mem::size_of;
use std::path::Path;
use windows::Win32::Foundation::{HANDLE, HWND, TRUST_E_NOSIGNATURE};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_DATA_UNION_CHOICE, WINTRUST_FILE_INFO, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
    WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTD_UICONTEXT_EXECUTE, WTHelperGetProvSignerFromChain,
    WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::core::PCWSTR;

pub(super) fn verify_subject(
    handle: HANDLE,
    final_path: &Path,
    expected_subject: &str,
) -> Result<(), PlatformError> {
    verify_identity(handle, final_path, expected_subject, None)
}

pub(super) fn verify(
    handle: HANDLE,
    final_path: &Path,
    expected_subject: &str,
    expected_spki_sha256: &SignerSpkiSha256,
) -> Result<(), PlatformError> {
    verify_identity(
        handle,
        final_path,
        expected_subject,
        Some(expected_spki_sha256),
    )
}

/// Verifies a Windows component: its embedded signature or, when it has none, the system
/// catalog that lists its hash. The signer must be the same in both cases.
pub(super) fn verify_system_component(
    handle: HANDLE,
    final_path: &Path,
    expected_subject: &str,
) -> Result<(), PlatformError> {
    let path = wide_path(final_path)?;
    let embedded = TrustVerification::open(TrustSubject::file(handle, &path));
    if embedded.status != TRUST_E_NOSIGNATURE.0 {
        return embedded.finish(expected_subject, None);
    }
    finish_verification(Ok(()), embedded.close())?;
    catalog::verify_member(handle, &path, expected_subject)
}

fn verify_identity(
    handle: HANDLE,
    final_path: &Path,
    expected_subject: &str,
    expected_spki_sha256: Option<&SignerSpkiSha256>,
) -> Result<(), PlatformError> {
    let path = wide_path(final_path)?;
    TrustVerification::open(TrustSubject::file(handle, &path))
        .finish(expected_subject, expected_spki_sha256)
}

/// The object whose signature is checked. `WinVerifyTrust` keeps a pointer to it until the
/// state is closed, so it lives in a box beside the state.
pub(super) enum TrustSubject<'a> {
    File(Box<WINTRUST_FILE_INFO>, PhantomData<&'a [u16]>),
    CatalogMember(Box<WINTRUST_CATALOG_INFO>, PhantomData<&'a [u16]>),
}

impl<'a> TrustSubject<'a> {
    fn file(handle: HANDLE, path: &'a [u16]) -> Self {
        Self::File(
            Box::new(WINTRUST_FILE_INFO {
                cbStruct: u32::try_from(size_of::<WINTRUST_FILE_INFO>())
                    .expect("WINTRUST_FILE_INFO size"),
                pcwszFilePath: PCWSTR(path.as_ptr()),
                hFile: handle,
                pgKnownSubject: std::ptr::null_mut(),
            }),
            PhantomData,
        )
    }

    fn choice(&mut self) -> (WINTRUST_DATA_UNION_CHOICE, WINTRUST_DATA_0) {
        match self {
            Self::File(info, _) => (
                WTD_CHOICE_FILE,
                WINTRUST_DATA_0 {
                    pFile: &raw mut **info,
                },
            ),
            Self::CatalogMember(info, _) => (
                WTD_CHOICE_CATALOG,
                WINTRUST_DATA_0 {
                    pCatalog: &raw mut **info,
                },
            ),
        }
    }
}

pub(super) struct TrustVerification<'a> {
    _subject: TrustSubject<'a>,
    action: windows::core::GUID,
    trust_data: WINTRUST_DATA,
    status: i32,
}

impl<'a> TrustVerification<'a> {
    pub(super) fn open(mut subject: TrustSubject<'a>) -> Self {
        let (choice, pointer) = subject.choice();
        let mut trust_data = WINTRUST_DATA {
            cbStruct: u32::try_from(size_of::<WINTRUST_DATA>()).expect("WINTRUST_DATA size"),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwUnionChoice: choice,
            Anonymous: pointer,
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
            dwUIContext: WTD_UICONTEXT_EXECUTE,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = unsafe {
            WinVerifyTrust(
                HWND::default(),
                &raw mut action,
                (&raw mut trust_data).cast(),
            )
        };
        Self {
            _subject: subject,
            action,
            trust_data,
            status,
        }
    }

    pub(super) fn finish(
        self,
        expected_subject: &str,
        expected_spki_sha256: Option<&SignerSpkiSha256>,
    ) -> Result<(), PlatformError> {
        let verification_result = self.verify_signer(expected_subject, expected_spki_sha256);
        // A VERIFY call must always be paired with exactly one CLOSE call, including
        // a rejected verification whose state data cannot be inspected.
        finish_verification(verification_result, self.close())
    }

    fn verify_signer(
        &self,
        expected_subject: &str,
        expected_spki_sha256: Option<&SignerSpkiSha256>,
    ) -> Result<(), PlatformError> {
        if self.status != 0 {
            return Err(PlatformError::TrustFailure(format!(
                "WinVerifyTrust rejected the executable (0x{:08x})",
                self.status.cast_unsigned()
            )));
        }
        let context = unsafe { signed_certificate(self.trust_data.hWVTStateData)? };
        match expected_spki_sha256 {
            Some(pin) => verify_certificate_identity(context, expected_subject, pin),
            None => unsafe { verify_subject_only(context, expected_subject) },
        }
    }

    fn close(mut self) -> i32 {
        unsafe { close_state(&mut self.action, &mut self.trust_data) }
    }
}

fn finish_verification(
    verification_result: Result<(), PlatformError>,
    close_status: i32,
) -> Result<(), PlatformError> {
    verification_result?;
    if close_status != 0 {
        return Err(PlatformError::TrustFailure(format!(
            "WinVerifyTrust state cleanup failed (0x{:08x})",
            close_status.cast_unsigned()
        )));
    }
    Ok(())
}

unsafe fn verify_subject_only(
    context: *const windows::Win32::Security::Cryptography::CERT_CONTEXT,
    expected_subject: &str,
) -> Result<(), PlatformError> {
    let certificate = unsafe { context.as_ref() }.ok_or_else(|| {
        PlatformError::TrustFailure("signer certificate context is missing".into())
    })?;
    let info = unsafe { certificate.pCertInfo.as_ref() }
        .ok_or_else(|| PlatformError::TrustFailure("signer certificate has no subject".into()))?;
    if canonical_x500_subject(&info.Subject)? != expected_subject {
        return Err(PlatformError::TrustFailure(
            "Authenticode signer subject does not exactly match the canonical policy subject"
                .into(),
        ));
    }
    Ok(())
}

unsafe fn signed_certificate(
    state: HANDLE,
) -> Result<*const windows::Win32::Security::Cryptography::CERT_CONTEXT, PlatformError> {
    // WinTrust owns the returned provider data until the matching CLOSE call.
    let provider = unsafe { WTHelperProvDataFromStateData(state) };
    if provider.is_null() {
        return Err(PlatformError::TrustFailure(
            "WinVerifyTrust did not expose signer data".into(),
        ));
    }
    let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, false, 0) };
    if signer.is_null() || unsafe { (*signer).csCertChain } == 0 {
        return Err(PlatformError::TrustFailure(
            "WinVerifyTrust did not expose an embedded signer certificate".into(),
        ));
    }
    let certificate = unsafe { (*signer).pasCertChain };
    if certificate.is_null() || unsafe { (*certificate).pCert }.is_null() {
        return Err(PlatformError::TrustFailure(
            "WinVerifyTrust signer certificate is missing".into(),
        ));
    }
    let context = unsafe { (*certificate).pCert };
    Ok(context)
}

unsafe fn close_state(action: &mut windows::core::GUID, trust_data: &mut WINTRUST_DATA) -> i32 {
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            HWND::default(),
            action,
            std::ptr::from_mut::<WINTRUST_DATA>(trust_data).cast(),
        )
    }
}

fn wide_path(path: &Path) -> Result<Vec<u16>, PlatformError> {
    let mut value = super::handle_path::encoded_wide_path(path);
    if value.contains(&0) {
        return Err(PlatformError::TrustFailure(
            "executable path contains an interior NUL".into(),
        ));
    }
    value.push(0);
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_with_interior_nul_is_rejected() {
        assert!(wide_path(Path::new("C:\\bad\0.exe")).is_err());
    }

    #[test]
    fn failed_verification_remains_primary_when_state_cleanup_also_fails() {
        let primary = PlatformError::TrustFailure("primary verification failure".into());
        let result = finish_verification(Err(primary), -1);
        assert!(matches!(
            result,
            Err(PlatformError::TrustFailure(message)) if message == "primary verification failure"
        ));
    }

    #[test]
    fn state_cleanup_failure_is_reported_after_successful_verification() {
        let result = finish_verification(Ok(()), -1);
        assert!(matches!(
            result,
            Err(PlatformError::TrustFailure(message)) if message.contains("state cleanup failed")
        ));
    }
}
