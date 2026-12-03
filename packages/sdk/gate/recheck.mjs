// The execute-time re-check of spec 01 §4.3 (owner-approved amendment
// 2026-11-22), as a gate function. Port of the Go
// engine/internal/runtime/preapproval/recheck.go `Recheck`: the same order,
// codes and refusal body.
//
// Immediately before forwarding, over the exact arguments it is about to
// send, the gate recomputes arguments_hash (spec 01 §4.1) and compares it
// with the ADMITTED hash (never a hash the agent declared) and with
// subject.arguments_hash of every counted approval, and compares tool_name and
// server_id. Any difference: nothing is sent, and the client gets
//
//   {"jsonrpc":"2.0","id":…,"error":{"code":-32001,
//    "message":"Intentrax gate refused the call",
//    "data":{"admission_request_hash","admitted_arguments_hash",
//            "intentrax_code":"ARGUMENTS_MISMATCH"|"TOOL_MISMATCH",
//            "presented_arguments_hash"?}}}

import { argumentsHash } from "../approve/approve.mjs";

export const GATE_REFUSAL_CODE = -32001;
export const GATE_REFUSAL_MESSAGE = "Intentrax gate refused the call";
export const ARGUMENTS_MISMATCH = "ARGUMENTS_MISMATCH";
export const TOOL_MISMATCH = "TOOL_MISMATCH";
export const EXECUTE_RECHECK_PROFILE = "intentrax.execute_recheck/0.1";

const HEX64 = /^[0-9a-f]{64}$/;

// recheck(admitted, rpcId, toolName, serverId, outgoingArguments) -> null when
// the call may be forwarded, else the JSON-RPC refusal.
//   admitted: {admission_request_hash, arguments_hash, tool_name, server_id,
//              approved_arguments_hashes?: string[]}
//   outgoingArguments: the exact JSON text about to be sent (duplicate member
//     names are then refused), or the value.
export function recheck(admitted, rpcId, toolName, serverId, outgoingArguments) {
  const refuse = (code, presented) => {
    const data = {
      admission_request_hash: admitted.admission_request_hash,
      admitted_arguments_hash: admitted.arguments_hash,
      intentrax_code: code,
    };
    if (presented) data.presented_arguments_hash = presented;
    return { jsonrpc: "2.0", id: rpcId, error: { code: GATE_REFUSAL_CODE, message: GATE_REFUSAL_MESSAGE, data } };
  };
  if (toolName !== admitted.tool_name || serverId !== admitted.server_id) return refuse(TOOL_MISMATCH, "");
  let presented;
  try {
    presented = argumentsHash(outgoingArguments).hash;
  } catch {
    return refuse(ARGUMENTS_MISMATCH, "");
  }
  if (typeof admitted.arguments_hash !== "string" || !HEX64.test(admitted.arguments_hash) || presented !== admitted.arguments_hash) {
    return refuse(ARGUMENTS_MISMATCH, presented);
  }
  for (const h of admitted.approved_arguments_hashes ?? []) {
    if (presented !== h) return refuse(ARGUMENTS_MISMATCH, presented);
  }
  return null;
}
