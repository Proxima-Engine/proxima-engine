use crate::protocol::{
    parse_backend_frame, parse_frontend_frame, parse_startup_packet, BackendMessage, StartupPacket,
    AUTHENTICATION_TAG, AUTH_OK, ERROR_RESPONSE_TAG, READY_FOR_QUERY_TAG,
};
use crate::tenant::{TenantContext, TenantTokenVerifier};
use crate::workload_identity::WorkloadIdentityRegistry;
use reqwest::Client;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub trait PgStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> PgStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}
pub type BoxedPgStream = Box<dyn PgStream>;
use tracing::debug;

const MAX_STARTUP_PACKET: usize = 16 * 1024 * 1024;
const TENANT_TOKEN_PARAMETER: &str = "proxima_tenant_token";
const WORKLOAD_BINDING_PARAMETER: &str = "proxima_workload_identity_binding";
const WORKLOAD_TOKEN_PARAMETER: &str = "proxima_workload_identity_token";
const POSTGRES_IDENTIFIER_MAX_BYTES: usize = 63;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstablishedSession {
    pub tenant_context: Option<TenantContext>,
}

pub async fn establish(
    client: BoxedPgStream,
    upstream: BoxedPgStream,
    verifier: Option<&TenantTokenVerifier>,
    tenant_role_prefix: &str,
) -> io::Result<(BoxedPgStream, BoxedPgStream, EstablishedSession)> {
    establish_with_workload_identity(client, upstream, verifier, tenant_role_prefix, None, None)
        .await
}

pub async fn establish_with_workload_identity(
    mut client: BoxedPgStream,
    mut upstream: BoxedPgStream,
    verifier: Option<&TenantTokenVerifier>,
    tenant_role_prefix: &str,
    workload_registry: Option<&WorkloadIdentityRegistry>,
    identity_client: Option<&Client>,
) -> io::Result<(BoxedPgStream, BoxedPgStream, EstablishedSession)> {
    let startup = read_startup(&mut client).await?;

    match startup {
        StartupPacket::Startup {
            protocol_version,
            parameters,
        } => {
            let (startup, tenant_context) = prepare_startup_with_identity(
                protocol_version,
                parameters,
                verifier,
                tenant_role_prefix,
                workload_registry,
                identity_client,
            )
            .await?;
            debug!(
                tenant_bound = tenant_context.is_some(),
                "PostgreSQL startup packet received"
            );
            forward_startup(&mut upstream, &startup).await?;
            broker_startup_authentication(&mut client, &mut upstream).await?;
            Ok((client, upstream, EstablishedSession { tenant_context }))
        }
        StartupPacket::SslRequest => {
            upstream
                .write_all(&encode_startup(&StartupPacket::SslRequest)?)
                .await?;
            let mut response = [0u8; 1];
            upstream.read_exact(&mut response).await?;
            client.write_all(&response).await?;

            if response[0] == b'S' {
                if verifier.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Proxima tenant enforcement cannot run through end-to-end TLS without TLS termination",
                    ));
                }
                return Ok((
                    client,
                    upstream,
                    EstablishedSession {
                        tenant_context: None,
                    },
                ));
            }

            let startup = read_startup(&mut client).await?;
            match startup {
                StartupPacket::Startup {
                    protocol_version,
                    parameters,
                } => {
                    let (startup, tenant_context) = prepare_startup_with_identity(
                        protocol_version,
                        parameters,
                        verifier,
                        tenant_role_prefix,
                        workload_registry,
                        identity_client,
                    )
                    .await?;
                    forward_startup(&mut upstream, &startup).await?;
                    broker_startup_authentication(&mut client, &mut upstream).await?;
                    Ok((client, upstream, EstablishedSession { tenant_context }))
                }
                other => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("expected PostgreSQL startup after SSL rejection, got {other:?}"),
                )),
            }
        }
        StartupPacket::CancelRequest {
            process_id,
            secret_key,
        } => {
            forward_startup(
                &mut upstream,
                &StartupPacket::CancelRequest {
                    process_id,
                    secret_key,
                },
            )
            .await?;
            Ok((
                client,
                upstream,
                EstablishedSession {
                    tenant_context: None,
                },
            ))
        }
        StartupPacket::Unknown { .. } => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported PostgreSQL startup packet",
        )),
    }
}

async fn prepare_startup_with_identity(
    protocol_version: i32,
    parameters: Vec<(String, String)>,
    verifier: Option<&TenantTokenVerifier>,
    tenant_role_prefix: &str,
    workload_registry: Option<&WorkloadIdentityRegistry>,
    identity_client: Option<&Client>,
) -> io::Result<(StartupPacket, Option<TenantContext>)> {
    let mut binding_id = None;
    let mut workload_token = None;
    let mut duplicate_identity_parameter = false;
    let mut forwarded = Vec::with_capacity(parameters.len());
    for (key, value) in parameters {
        if key == WORKLOAD_BINDING_PARAMETER {
            if binding_id.replace(value).is_some() {
                duplicate_identity_parameter = true;
            }
        } else if key == WORKLOAD_TOKEN_PARAMETER {
            if workload_token.replace(value).is_some() {
                duplicate_identity_parameter = true;
            }
        } else if key == "options" {
            let (clean, option_binding, option_token) =
                extract_workload_identity_from_options(&value)?;
            if let Some(value) = option_binding {
                if binding_id.replace(value).is_some() {
                    duplicate_identity_parameter = true;
                }
            }
            if let Some(value) = option_token {
                if workload_token.replace(value).is_some() {
                    duplicate_identity_parameter = true;
                }
            }
            if !clean.is_empty() {
                forwarded.push((key, clean));
            }
        } else {
            forwarded.push((key, value));
        }
    }
    let parameters = forwarded;
    if duplicate_identity_parameter {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "duplicate Proxima workload identity startup parameter",
        ));
    }
    let workload_binding_id = binding_id.clone();
    let (startup, mut tenant_context) =
        prepare_startup(protocol_version, parameters, verifier, tenant_role_prefix)?;
    match (binding_id, workload_token) {
        (None, None) => {}
        (Some(id), token) => {
            let registry = workload_registry.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "workload identity admission is not configured on this Engine node",
                )
            })?;
            let client = identity_client.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "workload identity verification client is unavailable",
                )
            })?;
            let context = tenant_context.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "workload identity requires the Cloud-signed Proxima tenant token",
                )
            })?;
            registry
                .authorize_for_tenant(&id, token.as_deref(), &context.tenant_id, client)
                .await
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("workload identity rejected: {error}"),
                    )
                })?;
        }
        (None, Some(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "workload identity token requires a Cloud-authorized binding identifier",
            ))
        }
    }
    if let (Some(binding_id), Some(context)) = (workload_binding_id, tenant_context.as_mut()) {
        context.workload_binding_id = Some(binding_id);
    }
    Ok((startup, tenant_context))
}

fn ensure_workload_tenant_matches(
    workload_tenant: Option<&str>,
    tenant_context: Option<&TenantContext>,
) -> io::Result<()> {
    let Some(expected_tenant) = workload_tenant else {
        return Ok(());
    };
    let context = tenant_context.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "workload identity requires the Cloud-signed Proxima tenant token",
        )
    })?;
    if context.tenant_id != expected_tenant {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "workload identity binding and Proxima tenant token resolve to different tenants",
        ));
    }
    Ok(())
}

fn extract_workload_identity_from_options(
    value: &str,
) -> io::Result<(String, Option<String>, Option<String>)> {
    let mut tokens = value.split_whitespace().peekable();
    let mut output = Vec::new();
    let mut binding_id = None;
    let mut workload_token = None;
    while let Some(token) = tokens.next() {
        let assignment = if token == "-c" {
            Some(tokens.next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "options contains incomplete -c")
            })?)
        } else {
            None
        };
        let candidate = assignment.unwrap_or(token);
        if let Some(value) = candidate.strip_prefix("proxima_workload_identity_binding=") {
            if value.is_empty() || binding_id.replace(value.to_owned()).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid or duplicate workload identity binding option",
                ));
            }
        } else if let Some(value) = candidate.strip_prefix("proxima_workload_identity_token=") {
            if value.is_empty() || workload_token.replace(value.to_owned()).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid or duplicate workload identity token option",
                ));
            }
        } else if let Some(assignment) = assignment {
            output.push("-c".to_owned());
            output.push(assignment.to_owned());
        } else {
            output.push(candidate.to_owned());
        }
    }
    Ok((output.join(" "), binding_id, workload_token))
}

fn prepare_startup(
    protocol_version: i32,
    parameters: Vec<(String, String)>,
    verifier: Option<&TenantTokenVerifier>,
    tenant_role_prefix: &str,
) -> io::Result<(StartupPacket, Option<TenantContext>)> {
    let mut tenant_token = None;
    let mut forwarded = Vec::with_capacity(parameters.len());

    for (key, value) in parameters {
        if key == TENANT_TOKEN_PARAMETER {
            if tenant_token.replace(value).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate Proxima tenant token",
                ));
            }
        } else if key == "options" {
            let (clean_options, option_token) = extract_tenant_token_from_options(&value)?;
            if let Some(option_token) = option_token {
                if tenant_token.replace(option_token).is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate Proxima tenant token",
                    ));
                }
            }
            if !clean_options.is_empty() {
                forwarded.push((key, clean_options));
            }
        } else {
            forwarded.push((key, value));
        }
    }

    let tenant_context = match verifier {
        Some(verifier) => {
            let token = tenant_token.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Proxima tenant token is required",
                )
            })?;

            Some(verifier.verify_now(&token).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("invalid Proxima tenant token: {error}"),
                )
            })?)
        }
        None => None,
    };

    if let Some(context) = tenant_context.as_ref() {
        let normalized_tenant_id = context.tenant_id.replace('-', "_");
        let role = format!("{tenant_role_prefix}{normalized_tenant_id}");
        if role.len() > POSTGRES_IDENTIFIER_MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tenant role name exceeds PostgreSQL identifier limit",
            ));
        }
        forwarded.retain(|(key, _)| key != "user");
        forwarded.push(("user".to_owned(), role));
    }

    Ok((
        StartupPacket::Startup {
            protocol_version,
            parameters: forwarded,
        },
        tenant_context,
    ))
}

fn extract_tenant_token_from_options(value: &str) -> io::Result<(String, Option<String>)> {
    let mut tokens = value.split_whitespace().peekable();
    let mut output = Vec::new();
    let mut tenant_token = None;

    while let Some(token) = tokens.next() {
        if token == "-c" {
            let assignment = tokens.next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "options contains incomplete -c")
            })?;
            if let Some(token_value) = assignment.strip_prefix("proxima_tenant_token=") {
                if token_value.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Proxima tenant token in options is empty",
                    ));
                }
                if tenant_token.replace(token_value.to_owned()).is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate Proxima tenant token",
                    ));
                }
                continue;
            }
            output.push("-c".to_owned());
            output.push(assignment.to_owned());
        } else if let Some(token_value) = token.strip_prefix("proxima_tenant_token=") {
            if token_value.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Proxima tenant token in options is empty",
                ));
            }
            if tenant_token.replace(token_value.to_owned()).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate Proxima tenant token",
                ));
            }
        } else {
            output.push(token.to_owned());
        }
    }

    Ok((output.join(" "), tenant_token))
}

async fn broker_startup_authentication(
    client: &mut dyn PgStream,
    upstream: &mut dyn PgStream,
) -> io::Result<()> {
    let mut authenticated = false;

    loop {
        let frame = read_backend_frame(upstream).await?;
        client.write_all(&frame).await?;

        let message = parse_backend_frame(&frame)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete backend frame")
            })?
            .0;

        if message.tag == ERROR_RESPONSE_TAG {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "PostgreSQL authentication/startup failed",
            ));
        }

        if message.tag == AUTHENTICATION_TAG {
            let auth_code = parse_authentication_code(&message)?;
            match auth_code {
                AUTH_OK => authenticated = true,
                3 | 5 | 7 | 8 | 9 | 10 | 11 => {
                    let response = read_frontend_frame(client).await?;
                    upstream.write_all(&response).await?;
                }
                12 => {}
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!("unsupported PostgreSQL authentication method: {other}"),
                    ));
                }
            }
        }

        if message.tag == READY_FOR_QUERY_TAG {
            if !authenticated {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "PostgreSQL session became ready without AuthenticationOk",
                ));
            }
            return Ok(());
        }
    }
}

fn parse_authentication_code(message: &BackendMessage) -> io::Result<i32> {
    if message.payload.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated PostgreSQL authentication message",
        ));
    }
    Ok(i32::from_be_bytes(message.payload[..4].try_into().unwrap()))
}

async fn read_backend_frame(stream: &mut dyn PgStream) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let length = i32::from_be_bytes(header[1..5].try_into().unwrap());
    if !(4..=MAX_STARTUP_PACKET as i32).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid PostgreSQL backend frame length: {length}"),
        ));
    }
    let mut frame = vec![0u8; 5 + length as usize - 4];
    frame[..5].copy_from_slice(&header);
    stream.read_exact(&mut frame[5..]).await?;
    Ok(frame)
}

async fn read_frontend_frame(stream: &mut dyn PgStream) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let length = i32::from_be_bytes(header[1..5].try_into().unwrap());
    if !(4..=MAX_STARTUP_PACKET as i32).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid PostgreSQL frontend frame length: {length}"),
        ));
    }
    let mut frame = vec![0u8; 5 + length as usize - 4];
    frame[..5].copy_from_slice(&header);
    stream.read_exact(&mut frame[5..]).await?;
    parse_frontend_frame(&frame)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete frontend frame"))?;
    Ok(frame)
}

async fn read_startup(stream: &mut dyn PgStream) -> io::Result<StartupPacket> {
    let mut length_bytes = [0u8; 4];
    stream.read_exact(&mut length_bytes).await?;

    let length = u32::from_be_bytes(length_bytes) as usize;
    if !(8..=MAX_STARTUP_PACKET).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid PostgreSQL startup length: {length}"),
        ));
    }

    let mut packet = vec![0u8; length];
    packet[..4].copy_from_slice(&length_bytes);
    stream.read_exact(&mut packet[4..]).await?;

    parse_startup_packet(&packet)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
        .map(|(startup, _)| startup)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete startup packet"))
}

async fn forward_startup(stream: &mut dyn PgStream, startup: &StartupPacket) -> io::Result<()> {
    stream.write_all(&encode_startup(startup)?).await
}

fn encode_startup(startup: &StartupPacket) -> io::Result<Vec<u8>> {
    match startup {
        StartupPacket::SslRequest => Ok(8i32
            .to_be_bytes()
            .into_iter()
            .chain(crate::protocol::SSL_REQUEST_CODE.to_be_bytes())
            .collect()),
        StartupPacket::CancelRequest {
            process_id,
            secret_key,
        } => {
            let mut packet = Vec::with_capacity(16);
            packet.extend_from_slice(&16i32.to_be_bytes());
            packet.extend_from_slice(&crate::protocol::CANCEL_REQUEST_CODE.to_be_bytes());
            packet.extend_from_slice(&process_id.to_be_bytes());
            packet.extend_from_slice(&secret_key.to_be_bytes());
            Ok(packet)
        }
        StartupPacket::Startup {
            protocol_version,
            parameters,
        } => {
            let mut body = Vec::new();
            body.extend_from_slice(&protocol_version.to_be_bytes());

            for (key, value) in parameters {
                body.extend_from_slice(key.as_bytes());
                body.push(0);
                body.extend_from_slice(value.as_bytes());
                body.push(0);
            }
            body.push(0);

            let length = body.len() + 4;
            let length = i32::try_from(length).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "startup packet too large")
            })?;

            let mut packet = Vec::with_capacity(length as usize);
            packet.extend_from_slice(&length.to_be_bytes());
            packet.extend_from_slice(&body);
            Ok(packet)
        }
        StartupPacket::Unknown { .. } => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cannot encode unknown startup packet",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenant::TenantTokenVerifier;
    use crate::workload_identity::WorkloadIdentityRegistry;
    use reqwest::Client;

    fn verifier() -> TenantTokenVerifier {
        TenantTokenVerifier::new(b"01234567890123456789012345678901").unwrap()
    }

    #[test]
    fn extracts_and_removes_tenant_token() {
        let verifier = verifier();
        let token = verifier.sign_for_test("tenant_a", u64::MAX);
        let (startup, context) = prepare_startup(
            crate::protocol::PROTOCOL_3_0,
            vec![
                ("user".into(), "proxima".into()),
                (TENANT_TOKEN_PARAMETER.into(), token),
            ],
            Some(&verifier),
            "proxima_tenant_",
        )
        .unwrap();

        assert_eq!(context.unwrap().tenant_id, "tenant_a");
        assert_eq!(
            startup,
            StartupPacket::Startup {
                protocol_version: crate::protocol::PROTOCOL_3_0,
                parameters: vec![("user".into(), "proxima_tenant_tenant_a".into())],
            }
        );
    }

    #[test]
    fn normalizes_hyphens_in_uuid_tenant_role() {
        let verifier = verifier();
        let tenant_id = "caeaad20-744b-4f3b-9f5d-feb95c051141";
        let token = verifier.sign_for_test(tenant_id, u64::MAX);
        let (startup, _) = prepare_startup(
            crate::protocol::PROTOCOL_3_0,
            vec![
                ("user".into(), "proxima".into()),
                (TENANT_TOKEN_PARAMETER.into(), token),
            ],
            Some(&verifier),
            "proxima_tenant_",
        )
        .unwrap();

        assert_eq!(
            startup,
            StartupPacket::Startup {
                protocol_version: crate::protocol::PROTOCOL_3_0,
                parameters: vec![(
                    "user".into(),
                    "proxima_tenant_caeaad20_744b_4f3b_9f5d_feb95c051141".into()
                )],
            }
        );
    }

    #[test]
    fn rejects_missing_token_when_enforcement_is_enabled() {
        let verifier = verifier();
        let error = prepare_startup(
            crate::protocol::PROTOCOL_3_0,
            vec![("user".into(), "proxima".into())],
            Some(&verifier),
            "proxima_tenant_",
        )
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn extracts_token_from_libpq_options() {
        let verifier = verifier();
        let token = verifier.sign_for_test("tenant_a", u64::MAX);
        let (options, extracted) = extract_tenant_token_from_options(&format!(
            "-c proxima_tenant_token={token} -c statement_timeout=1000"
        ))
        .unwrap();

        assert_eq!(extracted, Some(token));
        assert_eq!(options, "-c statement_timeout=1000");
    }

    #[test]
    fn rejects_duplicate_option_tokens() {
        let verifier = verifier();
        let token = verifier.sign_for_test("tenant_a", u64::MAX);
        let error = extract_tenant_token_from_options(&format!(
            "-c proxima_tenant_token={token} proxima_tenant_token={token}"
        ))
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_role_names_over_postgres_limit() {
        let verifier = verifier();
        let token = verifier.sign_for_test("tenant_a", u64::MAX);
        let error = prepare_startup(
            crate::protocol::PROTOCOL_3_0,
            vec![(TENANT_TOKEN_PARAMETER.into(), token)],
            Some(&verifier),
            &"x".repeat(63),
        )
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn rejects_invalid_tenant_signature() {
        let verifier = verifier();
        let mut token = verifier.sign_for_test("tenant_a", u64::MAX);
        let last = token.pop().unwrap();
        token.push(if last == 'a' { 'b' } else { 'a' });
        let error = prepare_startup(
            crate::protocol::PROTOCOL_3_0,
            vec![(TENANT_TOKEN_PARAMETER.into(), token)],
            Some(&verifier),
            "proxima_tenant_",
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn tenant_switch_between_connections_maps_to_distinct_roles() {
        let verifier = verifier();
        for (tenant, role) in [
            ("tenant_a", "proxima_tenant_tenant_a"),
            ("tenant_b", "proxima_tenant_tenant_b"),
            ("tenant_a", "proxima_tenant_tenant_a"),
        ] {
            let token = verifier.sign_for_test(tenant, u64::MAX);
            let (startup, context) = prepare_startup(
                crate::protocol::PROTOCOL_3_0,
                vec![
                    ("user".into(), "proxima".into()),
                    (TENANT_TOKEN_PARAMETER.into(), token),
                ],
                Some(&verifier),
                "proxima_tenant_",
            )
            .unwrap();
            assert_eq!(context.unwrap().tenant_id, tenant);
            assert_eq!(
                startup,
                StartupPacket::Startup {
                    protocol_version: crate::protocol::PROTOCOL_3_0,
                    parameters: vec![("user".into(), role.into())],
                }
            );
        }
    }

    #[test]
    fn extracts_workload_identity_from_libpq_options_without_forwarding_credentials() {
        let binding = "00000000-0000-4000-8000-000000000001";
        let token = "header.claims.signature";
        let (clean, found_binding, found_token) = extract_workload_identity_from_options(&format!(
            "-c statement_timeout=1000 -c {WORKLOAD_BINDING_PARAMETER}={binding} {WORKLOAD_TOKEN_PARAMETER}={token}"
        )).unwrap();
        assert_eq!(clean, "-c statement_timeout=1000");
        assert_eq!(found_binding.as_deref(), Some(binding));
        assert_eq!(found_token.as_deref(), Some(token));
    }

    #[test]
    fn rejects_duplicate_workload_identity_options() {
        let binding = "00000000-0000-4000-8000-000000000001";
        let duplicate = format!(
            "{WORKLOAD_BINDING_PARAMETER}={binding} {WORKLOAD_BINDING_PARAMETER}={binding}"
        );
        assert_eq!(
            extract_workload_identity_from_options(&duplicate)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn workload_identity_and_cloud_tenant_token_must_resolve_to_the_same_tenant() {
        let context = TenantContext {
            tenant_id: "tenant-a".into(),
            revocation_id: "fingerprint".into(),
            expires_at: u64::MAX,
            emergency: false,
            emergency_nonce_hash: None,
            workload_binding_id: None,
        };
        assert!(ensure_workload_tenant_matches(Some("tenant-a"), Some(&context)).is_ok());
        assert_eq!(
            ensure_workload_tenant_matches(Some("tenant-b"), Some(&context))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            ensure_workload_tenant_matches(Some("tenant-a"), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn duplicate_workload_identity_parameters_fail_before_provider_verification() {
        let registry = WorkloadIdentityRegistry::default();
        let client = Client::builder().build().unwrap();
        let error = prepare_startup_with_identity(
            crate::protocol::PROTOCOL_3_0,
            vec![
                (
                    WORKLOAD_BINDING_PARAMETER.into(),
                    "00000000-0000-4000-8000-000000000001".into(),
                ),
                (
                    WORKLOAD_BINDING_PARAMETER.into(),
                    "00000000-0000-4000-8000-000000000002".into(),
                ),
            ],
            Some(&verifier()),
            "proxima_tenant_",
            Some(&registry),
            Some(&client),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_duplicate_tokens() {
        let verifier = verifier();
        let token = verifier.sign_for_test("tenant_a", u64::MAX);
        let error = prepare_startup(
            crate::protocol::PROTOCOL_3_0,
            vec![
                (TENANT_TOKEN_PARAMETER.into(), token.clone()),
                (TENANT_TOKEN_PARAMETER.into(), token),
            ],
            Some(&verifier),
            "proxima_tenant_",
        )
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
    #[test]
    fn preserves_cloud_tenant_token_processing_after_workload_option_extraction() {
        let verifier = verifier();
        let token = verifier.sign_for_test("tenant-a", u64::MAX);
        let options = format!("-c proxima_tenant_token={token} -c statement_timeout=1000");
        let (clean, binding, workload_token) =
            extract_workload_identity_from_options(&options).unwrap();
        assert!(binding.is_none());
        assert!(workload_token.is_none());

        let (startup, context) = prepare_startup(
            crate::protocol::PROTOCOL_3_0,
            vec![("options".into(), clean)],
            Some(&verifier),
            "proxima_tenant_",
        )
        .unwrap();
        assert_eq!(context.unwrap().tenant_id, "tenant-a");
        assert_eq!(
            startup,
            StartupPacket::Startup {
                protocol_version: crate::protocol::PROTOCOL_3_0,
                parameters: vec![
                    ("options".into(), "-c statement_timeout=1000".into()),
                    ("user".into(), "proxima_tenant_tenant_a".into()),
                ],
            }
        );
    }
}
