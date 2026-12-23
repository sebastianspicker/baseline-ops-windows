//! Value-only identity decisions for capability 28.

use super::DomainRole;

// Values of the `SV_TYPE_*` flags in `lmserver.h`.
const SV_TYPE_DOMAIN_CTRL: u32 = 0x8;
const SV_TYPE_DOMAIN_BAKCTRL: u32 = 0x10;
const SV_TYPE_SERVER_NT: u32 = 0x8000;

/// Client Windows also runs the Server service, so only `SV_TYPE_SERVER_NT` marks a server.
pub(super) fn role_from_server_type(server_type: u32, domain_joined: bool) -> DomainRole {
    if server_type & SV_TYPE_DOMAIN_CTRL != 0 {
        return DomainRole::PrimaryDomainController;
    }
    if server_type & SV_TYPE_DOMAIN_BAKCTRL != 0 {
        return DomainRole::BackupDomainController;
    }
    match (server_type & SV_TYPE_SERVER_NT != 0, domain_joined) {
        (true, true) => DomainRole::MemberServer,
        (true, false) => DomainRole::StandaloneServer,
        (false, true) => DomainRole::MemberWorkstation,
        (false, false) => DomainRole::StandaloneWorkstation,
    }
}

/// A joined computer is named by its DNS domain, not by the `NetBIOS` name `NetAPI` returns.
///
/// An unreadable DNS domain stays empty so that it is never compared as a `NetBIOS` name.
pub(super) fn join_name(
    domain_joined: bool,
    netapi_name: String,
    dns_domain: Option<String>,
) -> String {
    if domain_joined {
        dns_domain.unwrap_or_default()
    } else {
        netapi_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_running_the_server_service_is_a_workstation() {
        assert_eq!(
            role_from_server_type(0x1003, true),
            DomainRole::MemberWorkstation
        );
        assert_eq!(
            role_from_server_type(0x1003, false),
            DomainRole::StandaloneWorkstation
        );
        assert_eq!(
            role_from_server_type(0x9003, true),
            DomainRole::MemberServer
        );
        assert_eq!(
            role_from_server_type(0x100b, true),
            DomainRole::PrimaryDomainController
        );
    }

    #[test]
    fn joined_computer_is_named_by_its_dns_domain() {
        let dns = Some("corp.example.com".to_owned());
        assert_eq!(
            join_name(true, "CORP".into(), dns.clone()),
            "corp.example.com"
        );
        assert_eq!(join_name(false, "WORKGROUP".into(), dns), "WORKGROUP");
        assert_eq!(join_name(true, "CORP".into(), None), "");
    }
}
