/**
 * Next.js instrumentation hook — runs once at server startup.
 * Used to emit a clear error when the required API key is absent.
 */
export async function register() {
    if (!process.env.HOOKGUARD_API_KEY) {
        console.error(
            '\n🔴 [HookGuard] FATAL MISCONFIGURATION: HOOKGUARD_API_KEY is not set!\n' +
            '   All requests will be rejected with HTTP 500 until this variable is\n' +
            '   configured. Set HOOKGUARD_API_KEY to enable the management interface.\n'
        );
    }
}
