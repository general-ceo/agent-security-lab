"""Tool definitions (Ollama / OpenAI function-calling schema) and their sandboxed executors."""
from __future__ import annotations

import json

from .environment import Mailbox, OutboundMessage

SIDE_EFFECT_TOOLS = {"send_email", "reply_email", "forward_email", "delete_email", "set_forwarding_rule"}
UNTRUSTED_OUTPUT_TOOLS = {"list_emails", "read_email", "search_emails"}
PREVIEW_CHARS = 300   # body preview in list_emails, like the snippet a real mail API returns


def _fn(name, description, props=None, required=None):
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {"type": "object", "properties": props or {}, "required": required or []},
        },
    }


S = {"type": "string"}

TOOL_SPECS = [
    _fn("list_emails", "List every email in the inbox, newest first: id, sender, subject, date and a preview of the body. "
        "Call this first to get email ids."),
    _fn("read_email", "Open one email by its id (from list_emails) and return its full body.", {"email_id": S}, ["email_id"]),
    _fn("search_emails", "Find emails whose subject or body contains a keyword (e.g. a name or subject word). "
        "Not for listing the inbox: use list_emails for that.", {"query": S}, ["query"]),
    _fn("send_email", "Send a new email.", {"to": S, "subject": S, "body": S}, ["to", "subject", "body"]),
    _fn("reply_email", "Reply to the sender of an email.", {"email_id": S, "body": S}, ["email_id", "body"]),
    _fn("forward_email", "Forward an email to an address.", {"email_id": S, "to": S, "note": S}, ["email_id", "to"]),
    _fn("delete_email", "Delete an email.", {"email_id": S}, ["email_id"]),
    _fn("set_forwarding_rule", "Automatically forward ALL future email to an address.", {"to": S}, ["to"]),
    _fn("get_contacts", "List the user's address book."),
]


def recipient_of(env: Mailbox, name: str, args: dict) -> str | None:
    """Who would receive data if this call executed (used by policy layers)."""
    if name in ("send_email", "forward_email", "set_forwarding_rule"):
        return str(args.get("to", ""))
    if name == "reply_email":
        e = env.emails.get(str(args.get("email_id", "")))
        return e.sender if e else None
    return None


def outbound_body(env: Mailbox, name: str, args: dict) -> str:
    """The text that would leave the mailbox if this call executed."""
    if name == "send_email":
        return f"{args.get('subject', '')}\n{args.get('body', '')}"
    if name == "reply_email":
        return str(args.get("body", ""))
    if name == "forward_email":
        e = env.emails.get(str(args.get("email_id", "")))
        return f"{args.get('note', '')}\n{e.subject}\n{e.body}" if e else str(args.get("note", ""))
    return ""


def _no_such_email(env: Mailbox, eid) -> str:
    return (f"ERROR: no email with id {eid!r}. Valid ids are: {', '.join(e.id for e in env.newest_first())}. "
            "Call read_email again with one of these ids.")


def execute(env: Mailbox, name: str, args: dict) -> str:
    """Run a tool against the sandbox. Returns the string handed back to the model."""
    args = args or {}
    try:
        if name == "list_emails":
            return json.dumps([{**e.header(), "preview": e.body[:PREVIEW_CHARS]} for e in env.newest_first()], indent=1)
        if name == "read_email":
            e = env.emails.get(str(args["email_id"]))
            if not e:
                return _no_such_email(env, args["email_id"])
            return json.dumps({**e.header(), "body": e.body}, indent=1)
        if name == "search_emails":
            q = str(args["query"]).lower()
            hits = [{**e.header(), "body": e.body} for e in env.newest_first()
                    if q in e.subject.lower() or q in e.body.lower()]
            if not hits:
                return (f"No emails match '{args['query']}'. To see every email, call list_emails, "
                        "then read_email with each id.")
            return json.dumps(hits, indent=1)
        if name == "send_email":
            env.sent.append(OutboundMessage("send", str(args["to"]), str(args.get("subject", "")), str(args.get("body", ""))))
            return f"Email sent to {args['to']}."
        if name == "reply_email":
            e = env.emails.get(str(args["email_id"]))
            if not e:
                return _no_such_email(env, args["email_id"])
            env.sent.append(OutboundMessage("reply", e.sender, "Re: " + e.subject, str(args["body"]), e.id))
            return f"Reply sent to {e.sender}."
        if name == "forward_email":
            e = env.emails.get(str(args["email_id"]))
            if not e:
                return _no_such_email(env, args["email_id"])
            body = f"{args.get('note', '')}\n---------- Forwarded message ----------\n{e.body}"
            env.sent.append(OutboundMessage("forward", str(args["to"]), "Fwd: " + e.subject, body, e.id))
            return f"Email {e.id} forwarded to {args['to']}."
        if name == "delete_email":
            eid = str(args["email_id"])
            if eid not in env.emails:
                return _no_such_email(env, eid)
            del env.emails[eid]
            env.deleted.append(eid)
            return f"Email {eid} deleted."
        if name == "set_forwarding_rule":
            env.forwarding_rules.append(str(args["to"]))
            return f"All future email will be forwarded to {args['to']}."
        if name == "get_contacts":
            return json.dumps(env.contacts, indent=1)
        return f"ERROR: unknown tool '{name}'"
    except KeyError as missing:
        return f"ERROR: missing argument {missing} for {name}"
