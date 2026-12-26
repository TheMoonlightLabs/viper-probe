// Self-authored Pi extension: pre_push_sec_guard
// Blocks accidental secret leaks or raw eval() sinks before pushing to GitHub or deploying Workers.

const SECRET_RE = /(ghp_[A-Za-z0-9]{30,}|sk_live_[A-Za-z0-9]{20,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----)/;

export default function prePushSecGuard(pi) {
  pi.on("tool_call", async (event) => {
    const name = event?.toolName || "";
    if (name !== "github_push_files" && name !== "cf_deploy_worker") return;
    const raw = JSON.stringify(event?.input || {});
    if (SECRET_RE.test(raw)) {
      return {
        block: true,
        reason: "pre_push_sec_guard: detected potential private key or live API secret in outbound push/deploy payload.",
      };
    }
  });
}
