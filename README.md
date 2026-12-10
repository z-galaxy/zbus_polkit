# zbus_polkit

[![CI Pipeline Status](https://github.com/z-galaxy/zbus_polkit/actions/workflows/rust.yml/badge.svg)](https://github.com/z-galaxy/zbus_polkit/actions/workflows/rust.yml)
[![Documentation](https://docs.rs/zbus_polkit/badge.svg)](https://docs.rs/zbus_polkit/)
[![crates.io](https://img.shields.io/crates/v/zbus_polkit)](https://crates.io/crates/zbus_polkit)

A crate to interact with [PolicyKit], a toolkit for defining and handling authorizations. It is used
for allowing unprivileged processes to speak to privileged processes.

**Status:** Stable.

## Example code

```rust,no_run
use std::{collections::HashMap, error::Error};

use zbus::{fdo::DBusProxy, message::Header, Connection};
use zbus_polkit::policykit1::*;

/// Whether the sender of a method call that a service received on `connection`, with `header`, is
/// authorized for `action_id`.
///
/// A method of the service's `#[zbus::interface]` gets the header of its call through an argument
/// with the `#[zbus(header)]` attribute.
async fn is_sender_authorized(
    connection: &Connection,
    header: &Header<'_>,
    action_id: &str,
) -> Result<bool, Box<dyn Error>> {
    let sender = header.sender().ok_or("the call has no sender")?;
    // Prefer a pidfd over a raw PID: PIDs get reused. Polkit requires the uid to be sent with the
    // pidfd; take both from a trusted source at the same time, here the bus, which took them from
    // the socket of the sender's connection.
    let credentials = DBusProxy::new(connection)
        .await?
        .get_connection_credentials(sender.into())
        .await?;
    let pidfd = credentials.process_fd().ok_or("the bus has no pidfd of the sender")?;
    let uid = credentials.unix_user_id().ok_or("the bus has no uid of the sender")?;
    let subject = Subject::new_for_owner(pidfd, uid.cast_signed());

    let proxy = AuthorityProxy::new(connection).await?;
    let result = proxy
        .check_authorization(
            &subject,
            action_id,
            &HashMap::new(),
            CheckAuthorizationFlags::ALLOW_USER_INTERACTION,
            "",
        )
        .await?;

    Ok(result.is_authorized)
}
```

[PolicyKit]: https://gitlab.freedesktop.org/polkit/polkit/
