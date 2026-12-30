/**
 * Request body schemas for council-api. They check what is PRESENT (type, size, content); the handlers
 * keep deciding what is required, so their messages and status codes are unchanged. Free-text limits
 * are generous on purpose: the handlers' own size rules (for example the 400,000 character prompt
 * budget) still answer first-hand, and the global guard caps the body at 1 MiB.
 */
import { list, obj, oneOf, rec, str, text } from "../../shared/validate";

const PROVIDERS = ["workers_ai", "self_hosted", "azure_foundry", "openrouter", "anthropic", "openai"] as const;

/** One council member, as sent by the browser or an API client. */
export const MEMBER = obj({
  id: str(120),
  provider: oneOf(...PROVIDERS),
  model: str(300),
  system_prompt: text(100_000),
});
const MEMBERS = list(MEMBER, 12);
/** Per-request provider keys for API-key callers: {anthropic, openai, openrouter}. Values stay secrets, never logged. */
const API_KEYS = rec(str(1000), 10, /^[a-z_]{1,40}$/);

export const DELIBERATE = obj({
  query: text(400_000),
  members: MEMBERS,
  chairman: MEMBER,
  gate_policy_ref: str(200),
  api_keys: API_KEYS,
});
export const MEMBER_CALL = obj({ member: MEMBER, system: text(400_000), prompt: text(400_000) });
export const CHAT = obj({ message: text(100_000), members: MEMBERS, api_keys: API_KEYS });
export const WORKSPACE = obj({ name: str(200), participants: list(str(200), 50) });
export const CONTEXT = obj({
  type: oneOf("note", "file_ref", "artifact", "council_session"),
  content: text(100_000),
  added_by: str(200),
});
export const TASK = obj({ title: str(500), assigned_to: str(200) });
export const TASK_PATCH = obj({ status: oneOf("pending", "in_progress", "done", "blocked"), assigned_to: str(200) });
export const DECOMPOSE = obj({ goal: text(100_000), members: MEMBERS, chairman: MEMBER, api_keys: API_KEYS });

