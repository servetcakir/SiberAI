import { readable, VERDICTS } from "./console-format.ts";
import type { ApiIncidentDetail, ApiSecurityEvent } from "@/types/siberai-api";

export interface IncidentFacts {
  /** Exactly what is sent. */
  text: string;
  /** Put the hidden user and computer names back into an answer. */
  restore: (text: string) => string;
}

const RULE = "    Rule: ";
const PLACEHOLDERS = /\b(?:USER|COMPUTER|DOMAIN)\d+\b/g;
const MAX_PROCESSES = 40;
const MAX_ACTIVITY = 8;
const MAX_COMMAND = 600;
const MAX_VALUE = 300;
const MAX_TEXT = 30_000;

const SHARED_NAMES = new Set([
  "system", "nt authority", "local service", "network service", "public", "default", "default user", "all users",
  "users", "user", "windows", "administrators", "administrator", "admin", "guest", "builtin", "localhost", "local",
]);
/** An option such as /p:secret, -password secret or token=secret. */
const SECRET_OPTION = /((?:^|[\s"';&?])(?:[-/]{1,2}(?:p|rp|pw)|[-/]{0,2}[\w-]*(?:pass|passwd|password|pwd|token|secret|api[-_]?key))(?:\s*[:=]\s*|\s+))(?![-/])("[^"]*"|'[^']*'|[^\s"']+)/gi;

function oneLine(text: string, length: number) {
  const line = text.replace(/\s+/g, " ").trim();
  return line.length > length ? `${line.slice(0, length)}…` : line;
}

function hideSecrets(text: string) {
  return text
    .replace(/\b(net1?(?:\.exe)?"?\s+user\s+(?:"[^"]*"|\S+)\s+)(?!\/)(\S+)/gi, "$1[hidden]")
    .replace(SECRET_OPTION, "$1[hidden]")
    .replace(/(:\/\/)[^\s/@]+@/g, "$1[hidden]@")
    // Packed text can hold anything. The rules already show the decoded command.
    .replace(/[A-Za-z0-9+/=]{80,}/g, "[encoded text]")
    .replace(/\bS-1-5-21(?:-\d+)+/gi, "S-1-5-21-[hidden]")
    .replace(/<(?=\/?incident)/gi, "[");
}

function activity(event: ApiSecurityEvent) {
  switch (event.category) {
    case "network_connection": return `connected to ${event.destination_hostname ?? event.destination_ip}:${event.destination_port}`;
    case "file_creation": return `created file ${event.file_path}`;
    case "registry_change": return `set registry value ${event.registry_key} = ${event.registry_value}`;
    case "dns_query": return `looked up ${event.dns_query}`;
    case "remote_thread": return `started code in ${event.target_process}`;
    case "process_access": return `opened memory of ${event.target_process}`;
    default: return readable(event.category);
  }
}

function escapeForPattern(text: string) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Replace the names of people and computers. This is a best effort, so the person also sees the text before it is sent. */
function hideNames(text: string, detail: ApiIncidentDetail): IncidentFacts {
  const hidden = new Map<string, string>();
  const original = new Map<string, string>();
  const counts: Record<string, number> = {};
  function hide(kind: string, name: string | null | undefined) {
    const key = name?.trim().toLowerCase();
    if (!name || !key || SHARED_NAMES.has(key) || hidden.has(key)) return;
    counts[kind] = (counts[kind] ?? 0) + 1;
    hidden.set(key, `${kind}${counts[kind]}`);
    original.set(`${kind}${counts[kind]}`, name.trim());
  }
  for (const host of new Set([detail.host, ...detail.events.flatMap((event) => [event.host, event.source_hostname])])) {
    hide("COMPUTER", host);
    const [computer, ...domain] = (host ?? "").split(".");
    if (domain.length) {
      hide("COMPUTER", computer);
      hide("DOMAIN", domain.join("."));
    }
  }
  const accounts = [...new Set(detail.events.map((event) => event.user))].map((user) => user?.split("\\") ?? []);
  // The user comes first, because a home computer or a domain can have the same name.
  for (const account of accounts) hide("USER", account.at(-1));
  for (const account of accounts) if (account.length > 1) hide("DOMAIN", account[0]);
  for (const [, name] of text.matchAll(/\\Users\\([^\\"\n]+)(?=\\)/gi)) hide("USER", name);

  let safe = text.replace(/(\\Users\\)([^\\"\n]+)(?=\\)/gi, (match, folder, name) => {
    const placeholder = hidden.get(name.trim().toLowerCase());
    return placeholder ? folder + placeholder : match;
  });
  const names = [...hidden.keys()].filter((name) => name.length > 2).sort((a, b) => b.length - a.length);
  if (names.length) {
    const pattern = new RegExp(`(?<![\\p{L}\\p{N}_])(?:${names.map(escapeForPattern).join("|")})(?![\\p{L}\\p{N}_])`, "giu");
    // SiberAI wrote the rule lines itself, so a user called "Code" must not change them.
    safe = safe.split("\n").map((line) => (line.startsWith(RULE) ? line : line.replace(pattern, (match) => hidden.get(match.toLowerCase()) ?? match))).join("\n");
  }
  return {
    text: safe,
    restore: (answer) => answer.replace(PLACEHOLDERS, (match) => original.get(match) ?? match),
  };
}

/** The part of an incident that an AI needs to explain it, without names and passwords where they can be recognized. */
export function incidentFacts(detail: ApiIncidentDetail): IncidentFacts {
  const lines = [
    `Computer: ${detail.host ?? "unknown"}`,
    `Verdict of the rules: ${detail.verdict ? VERDICTS[detail.verdict].label.toLowerCase() : "not analyzed"}, risk ${detail.risk_score}/100, severity ${detail.severity}`,
    'Processes, in the order they started. "Rule" lines are what the detection rules found.',
  ];
  const detected = detail.process_tree.filter((node) => node.detections.length);
  const kept = new Set([...detected, ...detail.process_tree.filter((node) => !node.detections.length)].slice(0, MAX_PROCESSES));
  const parents: (string | null)[] = [];
  for (const node of detail.process_tree) {
    parents.length = Math.min(parents.length, node.depth);
    const parent = parents.at(-1);
    parents.push(node.process);
    if (!kept.has(node)) continue;
    const role = node.in_incident || node.detections.length ? "" : " [only started the chain, not suspicious]";
    lines.push(oneLine(`- ${node.process ?? "unknown"}${parent ? ` (started by ${parent})` : ""}${role}`, MAX_VALUE));
    if (node.command_line) lines.push(`    command: ${oneLine(hideSecrets(node.command_line), MAX_COMMAND)}`);
    for (const rule of new Set(node.detections.map((item) => `${item.title}. ${item.description}`))) lines.push(RULE + rule);
    const decoded = node.detections.map((item) => item.evidence.decoded_command).find((item) => typeof item === "string");
    if (typeof decoded === "string") lines.push(`    decoded command: ${oneLine(hideSecrets(decoded), MAX_COMMAND)}`);
    const events = new Set([...node.connections, ...node.activity].map((event) => oneLine(hideSecrets(activity(event)), MAX_VALUE)));
    lines.push(...[...events].slice(0, MAX_ACTIVITY).map((line) => `    ${line}`));
  }
  if (detail.process_tree.length > kept.size) lines.push(`${detail.process_tree.length - kept.size} more processes are not listed.`);
  const text = lines.join("\n");
  return hideNames(text.length > MAX_TEXT ? `${text.slice(0, MAX_TEXT)}\nThe rest is not listed.` : text, detail);
}

export interface Explanation {
  whatHappened: string;
  whyItMatters: string;
  checkFirst: string[];
  /** Files and addresses in the answer that the log does not have. */
  notInLog: string[];
}

const NAMES = /[\w.-]+\.(?:exe|dll|bat|cmd|ps1|hta|docm|xlsm|dmp|aspx|com|net|org|sct|vbs|js|msc|inf|lnk)\b|\b\d{1,3}(?:\.\d{1,3}){3}\b/gi;

function filled(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

/** Read the answer. Returns null when a part is missing. */
export function readExplanation(answer: string, facts: IncidentFacts): Explanation | null {
  let value;
  try {
    value = JSON.parse(answer);
  } catch {
    return null;
  }
  const checks = value?.check_first;
  if (!filled(value?.what_happened) || !filled(value.why_it_matters) || !Array.isArray(checks) || !checks.length || !checks.every(filled)) return null;
  const known = facts.text.toLowerCase();
  const all = [value.what_happened, value.why_it_matters, ...checks].join(" ");
  const names = [...(all.match(NAMES) ?? []), ...(all.match(PLACEHOLDERS) ?? [])];
  return {
    whatHappened: facts.restore(value.what_happened.trim()),
    whyItMatters: facts.restore(value.why_it_matters.trim()),
    checkFirst: checks.map((item: string) => facts.restore(item.trim())),
    notInLog: [...new Set(names.filter((name) => !known.includes(name.toLowerCase())))],
  };
}
