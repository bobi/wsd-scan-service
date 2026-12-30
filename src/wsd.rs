//! WSD (Web Services for Devices) protocol namespaces, actions, and multicast constants.

pub mod soap {
    pub const NS: &str = "http://www.w3.org/2003/05/soap-envelope";
    pub const MEDIA_TYPE: &str = "application/soap+xml";
}

pub mod wsa {
    pub const NS: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
    pub const ANONYMOUS: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";
    pub const ACTION_FAULT: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing/fault";
}

pub mod xop {
    pub const NS: &str = "http://www.w3.org/2004/08/xop/include";
}

pub mod mex {
    pub const NS: &str = "http://schemas.xmlsoap.org/ws/2004/09/mex";
}

pub mod devprof {
    pub const NS: &str = "http://schemas.xmlsoap.org/ws/2006/02/devprof";
    pub const DIALECT_ACTION: &str = "http://schemas.xmlsoap.org/ws/2006/02/devprof/Action";
    pub const DIALECT_THIS_DEVICE: &str =
        "http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice";
    pub const DIALECT_THIS_MODEL: &str = "http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel";
    pub const DIALECT_RELATIONSHIP: &str =
        "http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship";
    pub const RELATIONSHIP_HOST: &str = "http://schemas.xmlsoap.org/ws/2006/02/devprof/host";
}

pub mod transfer {
    pub const NS: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer";
    pub const ACTION_GET: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get";
}

pub mod eventing {
    pub const NS: &str = "http://schemas.xmlsoap.org/ws/2004/08/eventing";
    pub const DELIVERY_PUSH: &str =
        "http://schemas.xmlsoap.org/ws/2004/08/eventing/DeliveryModes/Push";
    pub const ACTION_SUBSCRIBE: &str = "http://schemas.xmlsoap.org/ws/2004/08/eventing/Subscribe";
    pub const ACTION_RENEW: &str = "http://schemas.xmlsoap.org/ws/2004/08/eventing/Renew";
    pub const ACTION_UNSUBSCRIBE: &str =
        "http://schemas.xmlsoap.org/ws/2004/08/eventing/Unsubscribe";
    pub const ACTION_SUBSCRIPTION_END: &str =
        "http://schemas.xmlsoap.org/ws/2004/08/eventing/SubscriptionEnd";
    pub const STATUS_DELIVERY_FAILURE: &str =
        "http://schemas.xmlsoap.org/ws/2004/08/eventing/DeliveryFailure";
    pub const STATUS_SOURCE_SHUTTING_DOWN: &str =
        "http://schemas.xmlsoap.org/ws/2004/08/eventing/SourceShuttingDown";
    pub const STATUS_SOURCE_CANCELING: &str =
        "http://schemas.xmlsoap.org/ws/2004/08/eventing/SourceCanceling";

    pub mod fault {
        pub const UNABLE_TO_RENEW: &str = "UnableToRenew";
        pub const INVALID_MESSAGE: &str = "InvalidMessage";
        pub const INVALID_MESSAGE_INFORMATION_HEADER: &str = "InvalidMessageInformationHeader";
        pub const DESTINATION_UNREACHABLE: &str = "DestinationUnreachable";
    }
}

pub mod scan {
    pub const NS: &str = "http://schemas.microsoft.com/windows/2006/08/wdp/scan";
    pub const SERVICE_TYPE: &str = "ScannerServiceType";
    pub const DEVICE_TYPE: &str = "ScanDeviceType";

    pub mod action {
        pub const GET_SCANNER_ELEMENTS: &str =
            "http://schemas.microsoft.com/windows/2006/08/wdp/scan/GetScannerElements";
        pub const CREATE_JOB: &str =
            "http://schemas.microsoft.com/windows/2006/08/wdp/scan/CreateScanJob";
        pub const RETRIEVE_IMAGE: &str =
            "http://schemas.microsoft.com/windows/2006/08/wdp/scan/RetrieveImage";
        pub const CANCEL_JOB: &str =
            "http://schemas.microsoft.com/windows/2006/08/wdp/scan/CancelJob";
    }

    pub mod fault {
        pub const CLIENT_ERROR_NO_IMAGES_AVAILABLE: &str = "ClientErrorNoImagesAvailable";
        pub const CLIENT_ERROR_JOB_CANCELLED: &str = "ClientErrorJobCancelled";
        pub const CLIENT_ERROR_JOB_CANCELED: &str = "ClientErrorJobCanceled";
        pub const CLIENT_ERROR_JOB_ID_NOT_FOUND: &str = "ClientErrorJobIdNotFound";
        pub const SERVER_ERROR_JOB_CANCELED: &str = "ServerErrorJobCanceled";
        pub const SERVER_ERROR_JOB_CANCELLED: &str = "ServerErrorJobCancelled";
    }

    pub mod callback {
        pub const SCAN_AVAILABLE: &str =
            "http://schemas.microsoft.com/windows/2006/08/wdp/scan/ScanAvailableEvent";
        pub const SCANNER_ELEMENTS_CHANGE: &str =
            "http://schemas.microsoft.com/windows/2006/08/wdp/scan/ScannerElementsChangeEvent";
        pub const SCANNER_STATUS_SUMMARY: &str =
            "http://schemas.microsoft.com/windows/2006/08/wdp/scan/ScannerStatusSummaryEvent";
        pub const SCANNER_STATUS_CONDITION: &str =
            "http://schemas.microsoft.com/windows/2006/08/wdp/scan/ScannerStatusConditionEvent";
        pub const SCANNER_STATUS_CONDITION_CLEARED: &str =
            "http://schemas.microsoft.com/windows/2006/08/wdp/scan/ScannerStatusConditionClearedEvent";
        pub const JOB_STATUS: &str =
            "http://schemas.microsoft.com/windows/2006/08/wdp/scan/JobStatusEvent";
        pub const JOB_END_STATE: &str =
            "http://schemas.microsoft.com/windows/2006/08/wdp/scan/JobEndStateEvent";

        pub const ONE_WAY: &[&str] = &[
            SCANNER_ELEMENTS_CHANGE,
            SCANNER_STATUS_SUMMARY,
            SCANNER_STATUS_CONDITION,
            SCANNER_STATUS_CONDITION_CLEARED,
            JOB_STATUS,
            JOB_END_STATE,
        ];
    }
}

pub mod discovery {
    use std::net::{Ipv4Addr, Ipv6Addr};

    pub const NS: &str = "http://schemas.xmlsoap.org/ws/2005/04/discovery";
    pub const TO_DISCOVERY: &str = "urn:schemas-xmlsoap-org:ws:2005:04:discovery";

    pub const MULTICAST_IPV4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
    pub const MULTICAST_IPV6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x000c);
    pub const MULTICAST_PORT: u16 = 3702;

    pub const ACTION_HELLO: &str = "http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello";
    pub const ACTION_BYE: &str = "http://schemas.xmlsoap.org/ws/2005/04/discovery/Bye";
    pub const ACTION_PROBE: &str = "http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe";
    pub const ACTION_PROBE_MATCHES: &str =
        "http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches";
    pub const ACTION_RESOLVE: &str = "http://schemas.xmlsoap.org/ws/2005/04/discovery/Resolve";
    pub const ACTION_RESOLVE_MATCHES: &str =
        "http://schemas.xmlsoap.org/ws/2005/04/discovery/ResolveMatches";
}

/// Ranks a WSD HTTP(S) endpoint URL by address family preference (`(family_rank, scheme_rank)`),
/// preferring non-link-local IPv4 or IPv6 according to `prefer_ipv6`, and `http` over `https`.
pub(crate) fn endpoint_url_rank(url: &url::Url, prefer_ipv6: bool) -> (u8, u8) {
    let scheme_rank = match url.scheme() {
        "http" => 0,
        "https" => 1,
        _ => 2,
    };
    let family_rank = match url.host() {
        Some(url::Host::Ipv4(_)) => {
            if prefer_ipv6 {
                1
            } else {
                0
            }
        }
        Some(url::Host::Ipv6(v6)) => {
            if v6.is_unicast_link_local() {
                3
            } else if prefer_ipv6 {
                0
            } else {
                2
            }
        }
        Some(url::Host::Domain(_)) => 1,
        None => 4,
    };
    (family_rank, scheme_rank)
}
