/**
 * Body schemas for the two small Shield inputs that had only ad-hoc checks. The scan parser
 * (parseSubmission) and the Family helpers already bound and type every field they read, so they keep
 * their own validation. Text to be analysed is user content and may hold control characters, so it
 * is bounded and well-formed but not rejected for them (logText).
 */
import { bool, logText, obj, str } from "../../shared/validate";

export const CHECK_LINK = obj({ url: logText(20_000), text: logText(100_000) });
export const ENROLLMENT = obj({ label: str(1_000), webhook_url: str(2_048), forward_secops: bool });
