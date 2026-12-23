//! Windows certificate identity helpers for Authenticode trust decisions.

use crate::{PlatformError, SignerSpkiSha256};
use sha2::{Digest, Sha256};
use windows::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_NAME_STR_REVERSE_FLAG, CERT_STRING_TYPE, CERT_X500_NAME_STR, CertNameToStrW,
    CryptEncodeObject, X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
};

/// Common name first, as .NET, PowerShell, and the policy subjects write it. A certificate
/// stores the parts in the opposite order.
const SUBJECT_FORMAT: CERT_STRING_TYPE =
    CERT_STRING_TYPE(CERT_X500_NAME_STR.0 | CERT_NAME_STR_REVERSE_FLAG);

pub(in crate::trust) fn verify_certificate_identity(
    context: *const CERT_CONTEXT,
    expected_subject: &str,
    expected_spki_sha256: &SignerSpkiSha256,
) -> Result<(), PlatformError> {
    let info = unsafe { &*certificate_info(context)? };
    if canonical_x500_subject(&info.Subject)? != expected_subject {
        return Err(PlatformError::TrustFailure(
            "signer subject does not exactly match the canonical policy subject".into(),
        ));
    }
    let actual_spki = Sha256::digest(encode_subject_public_key_info(&info.SubjectPublicKeyInfo)?);
    let actual_spki: [u8; 32] = actual_spki.into();
    if !expected_spki_sha256.matches_digest(&actual_spki) {
        return Err(PlatformError::TrustFailure(
            "signer SubjectPublicKeyInfo SHA-256 does not match the external policy".into(),
        ));
    }
    Ok(())
}

fn certificate_info(
    context: *const CERT_CONTEXT,
) -> Result<*const windows::Win32::Security::Cryptography::CERT_INFO, PlatformError> {
    let certificate = unsafe { context.as_ref() }.ok_or_else(|| {
        PlatformError::TrustFailure("signer certificate context is missing".into())
    })?;
    (!certificate.pCertInfo.is_null())
        .then_some(certificate.pCertInfo.cast_const())
        .ok_or_else(|| PlatformError::TrustFailure("signer certificate has no subject".into()))
}

pub(in crate::trust) fn canonical_x500_subject(
    encoded_subject: &windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
) -> Result<String, PlatformError> {
    let characters =
        unsafe { CertNameToStrW(X509_ASN_ENCODING, encoded_subject, SUBJECT_FORMAT, None) };
    if characters == 0 {
        return Err(PlatformError::TrustFailure(
            "could not canonicalize the signer X.500 subject".into(),
        ));
    }
    let mut buffer = vec![0_u16; usize::try_from(characters).expect("subject length")];
    let written = unsafe {
        CertNameToStrW(
            X509_ASN_ENCODING,
            encoded_subject,
            SUBJECT_FORMAT,
            Some(&mut buffer),
        )
    };
    if written != characters || buffer.last() != Some(&0) {
        return Err(PlatformError::TrustFailure(
            "could not read the canonical signer X.500 subject".into(),
        ));
    }
    buffer.pop();
    String::from_utf16(&buffer)
        .map_err(|_| PlatformError::TrustFailure("signer X.500 subject is not valid UTF-16".into()))
}

fn encode_subject_public_key_info(
    public_key_info: &windows::Win32::Security::Cryptography::CERT_PUBLIC_KEY_INFO,
) -> Result<Vec<u8>, PlatformError> {
    let mut length = 0_u32;
    unsafe {
        CryptEncodeObject(
            X509_ASN_ENCODING,
            X509_PUBLIC_KEY_INFO,
            std::ptr::from_ref(public_key_info).cast(),
            None,
            &raw mut length,
        )
    }
    .map_err(|error| {
        PlatformError::TrustFailure(format!(
            "could not encode signer SubjectPublicKeyInfo: {error}"
        ))
    })?;
    if length == 0 {
        return Err(PlatformError::TrustFailure(
            "signer SubjectPublicKeyInfo encoding is empty".into(),
        ));
    }
    let mut encoded = vec![0_u8; usize::try_from(length).expect("SPKI encoding length")];
    unsafe {
        CryptEncodeObject(
            X509_ASN_ENCODING,
            X509_PUBLIC_KEY_INFO,
            std::ptr::from_ref(public_key_info).cast(),
            Some(encoded.as_mut_ptr()),
            &raw mut length,
        )
    }
    .map_err(|error| {
        PlatformError::TrustFailure(format!(
            "could not encode signer SubjectPublicKeyInfo: {error}"
        ))
    })?;
    encoded.truncate(usize::try_from(length).expect("SPKI encoding length"));
    if encoded.is_empty() {
        return Err(PlatformError::TrustFailure(
            "signer SubjectPublicKeyInfo encoding is empty".into(),
        ));
    }
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CertStrToNameW};
    use windows::core::w;

    #[test]
    fn subject_starts_with_the_common_name() {
        // Encoded in certificate order: country first.
        let mut encoded = [0_u8; 256];
        let mut length = u32::try_from(encoded.len()).expect("buffer size");
        unsafe {
            CertStrToNameW(
                X509_ASN_ENCODING,
                w!("C=US, S=Washington, L=Redmond, O=Microsoft Corporation, CN=Microsoft Windows"),
                CERT_X500_NAME_STR,
                None,
                Some(encoded.as_mut_ptr()),
                &raw mut length,
                None,
            )
        }
        .expect("encoded name");
        let subject = canonical_x500_subject(&CRYPT_INTEGER_BLOB {
            cbData: length,
            pbData: encoded.as_mut_ptr(),
        })
        .expect("subject");
        assert_eq!(
            subject,
            "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
        );
    }
}
