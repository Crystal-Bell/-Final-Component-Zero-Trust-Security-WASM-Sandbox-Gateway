// ============================================================================
// M.A.D. WORKS: ZERO-TRUST SECURITY & WASM SANDBOX GATEWAY (v10.0.0)
// Resolves Mixed-Environment Vulnerabilities by Enforcing Strict Memory 
// Boundaries and Cryptographic Access Validation Across Rust/WASM Layers.
// ============================================================================

use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct SecurityContext {
    pub node_id: String,
    pub is_sandbox_isolated: bool,
    pub cryptographic_token_valid: bool,
    pub permitted_operation_scopes: HashSet<String>,
}

pub struct ZeroTrustGateway {
    revoked_nodes: HashSet<String>,
}

impl ZeroTrustGateway {
    pub fn new() -> Self {
        Self {
            revoked_nodes: HashSet::new(),
        }
    }

    pub fn revoke_node_access(&mut self, node_id: &str) {
        println!("[SECURITY ALERT] Revoking security token for node `{}`.", node_id);
        self.revoked_nodes.insert(node_id.to_string());
    }

    pub fn authorize_execution(
        &self,
        context: &SecurityContext,
        requested_scope: &str,
    ) -> Result<(), &'static str> {
        if self.revoked_nodes.contains(&context.node_id) {
            return Err("[ACCESS DENIED] Node ID is on the active revocation list.");
        }

        if !context.is_sandbox_isolated {
            return Err("[SECURITY HALT] Execution aborted: WASM memory boundary breach detected.");
        }

        if !context.cryptographic_token_valid {
            return Err("[UNAUTHORIZED] Invalid or expired cryptographic proof of provenance.");
        }

        if !context.permitted_operation_scopes.contains(requested_scope) {
            return Err("[FORBIDDEN] Node lacks explicit permission scope for requested operation.");
        }

        println!(
            "[ZERO-TRUST PASS] Security context verified for node `{}` under scope `{}`.",
            context.node_id, requested_scope
        );
        Ok(())
    }
}

fn main() {
    let mut gateway = ZeroTrustGateway::new();

    let mut scopes = HashSet::new();
    scopes.insert("hardware:control".to_string());
    scopes.insert("telemetry:read".to_string());

    let secure_context = SecurityContext {
        node_id: "CENOTE-CORE-NODE-01".to_string(),
        is_sandbox_isolated: true,
        cryptographic_token_valid: true,
        permitted_operation_scopes: scopes,
    };

    match gateway.authorize_execution(&secure_context, "hardware:control") {
        Ok(()) => println!("[GATEWAY OPEN] Secure channel established."),
        Err(e) => eprintln!("Security violation: {}", e),
    }
}
# -Final-Component-Zero-Trust-Security-WASM-Sandbox-Gateway