use russh::{
    client,
    keys::{PublicKeyOrCertificate, ssh_key},
};

pub struct Client {
    pub server_public_key: Option<Vec<ssh_key::PublicKey>>,
}

// More SSH event handlers
// can be defined in this trait
// In this example, we're only using Channel, so these aren't needed.
impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // A host certificate embeds the host key the server proves possession
        // of during key exchange, so pinning compares against that key.
        let server_public_key = match server_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.key_data(),
            PublicKeyOrCertificate::Certificate(cert) => cert.public_key(),
        };
        match self.server_public_key {
            None => Ok(true),
            Some(ref key)
                if key.iter().any(|k| k.key_data() == server_public_key) =>
            {
                Ok(true)
            }
            _ => Err(russh::Error::UnknownKey),
        }
    }
}
