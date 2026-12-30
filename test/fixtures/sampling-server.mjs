#!/usr/bin/env node
// Test fixture: sends one server->agent request (id "s1") on start. When it receives a
// response or error for any id, it reports it back as a notification, so a test can see what
// the server actually got. Answers requests with {ok:true}.
import { createInterface } from "node:readline";

const send = (msg) => process.stdout.write(`${JSON.stringify(msg)}\n`);
send({ jsonrpc: "2.0", id: "s1", method: "sampling/createMessage", params: {} });
createInterface({ input: process.stdin }).on("line", (line) => {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }
  if (msg.method === undefined && msg.id !== undefined) {
    send({
      jsonrpc: "2.0",
      method: "notifications/message",
      params: { level: "info", data: { gotReplyFor: msg.id, errorCode: msg.error?.code ?? null } },
    });
  } else if (msg.method && msg.id !== undefined) {
    send({ jsonrpc: "2.0", id: msg.id, result: { ok: true } });
  }
});
