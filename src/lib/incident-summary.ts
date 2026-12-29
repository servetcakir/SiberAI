import type { ApiDetection, ApiIncidentDetail, ApiProcessNode, ApiSecurityEvent } from "@/types/siberai-api";

export interface IncidentSummary {
  /** What the detected programs did, in order. */
  steps: string[];
  /** Commands that matched no rule but ran in the same chain. */
  others: string[];
  moreOthers: number;
  why: string[];
}

const PASSWORDS = "This activity can expose the passwords of people who are signed in to this computer.";
const RECOVERY = "Without backups, files are harder to recover. Ransomware often removes them first.";
const HIDING = "Turning off protection or clearing logs makes an attack harder to notice.";
const RETURNS = "Something can run again later without anyone starting it.";
const RIGHTS = "Administrator rights let a program change almost anything on the computer.";
const INSIDE = "Code inside another program is harder to notice.";
const SPREADS = "Someone may be able to reach one computer from another.";
const RUNS_CODE = "Attackers use steps like these to run their own code on a computer.";
/** The most serious comes first. */
const WHY_ORDER = [PASSWORDS, RECOVERY, HIDING, RIGHTS, SPREADS, RETURNS, INSIDE, RUNS_CODE];

/** What each rule saw. A command shows what was asked for, not that it worked, so the words stay careful. */
const RULES: Record<string, [did: string, why: string]> = {
  "DET-PS-001": ["ran a command hidden with encoding", RUNS_CODE],
  "DET-PS-002": ["used options that hide its window or skip safety checks", RUNS_CODE],
  "DET-PS-003": ["was told to download a script and run it", RUNS_CODE],
  "DET-PS-004": ["was told to unpack hidden code and run it", RUNS_CODE],
  "DET-OFFICE-001": ["was started by {parent}, an Office program, which is unusual for a command tool", RUNS_CODE],
  "DET-LOL-001": ["was told to download or decode a file", RUNS_CODE],
  "DET-LOL-002": ["was told to run a script from the internet or from its own command", RUNS_CODE],
  "DET-LOL-003": ["was told to run a script written in its own command", RUNS_CODE],
  "DET-LOL-004": ["was told to download a file", RUNS_CODE],
  "DET-LOL-005": ["was told to load code in a way that can avoid security checks", RUNS_CODE],
  "DET-LOL-006": ["was started by {parent}, which shows help files, and that is unusual for a command tool", RUNS_CODE],
  "DET-DNS-001": ["looked up an internet address", RUNS_CODE],
  "DET-FILE-001": ["created a program or script", RUNS_CODE],
  "DET-TOOL-001": ["matches a known attack tool", RUNS_CODE],
  "DET-WEB-001": ["was started by {parent}, a web server, which can mean that someone planted a page there", RUNS_CODE],
  "DET-CRED-001": ["was told to copy the memory that holds passwords", PASSWORDS],
  "DET-CRED-002": ["was told to copy the memory of another program, a common way to get passwords", PASSWORDS],
  "DET-CRED-003": ["was told to copy the Windows password store", PASSWORDS],
  "DET-CRED-004": ["used a command made for stealing passwords", PASSWORDS],
  "DET-CRED-005": ["opened a program in a way that can read passwords from its memory", PASSWORDS],
  "DET-CRED-006": ["opened the memory that holds passwords in a suspicious way", PASSWORDS],
  "DET-PERSIST-001": ["was told to create a scheduled task", RETURNS],
  "DET-PERSIST-002": ["set a program to start at sign-in", RETURNS],
  "DET-PERSIST-003": ["was told to create a scheduled task that runs hidden or remote code", RETURNS],
  "DET-PERSIST-004": ["was told to set up a service that starts a script tool", RETURNS],
  "DET-FILE-002": ["added a program to the Startup folder", RETURNS],
  "DET-FILE-003": ["added a script to the Startup folder", RETURNS],
  "DET-REG-001": ["set a program to start at sign-in", RETURNS],
  "DET-REG-002": ["set a script tool to start at sign-in", RETURNS],
  "DET-REG-005": ["set a script to run at sign-in", RETURNS],
  "DET-REG-006": ["set a service to start a script tool", RETURNS],
  "DET-LATERAL-001": ["was told to create a task with full rights on another computer", SPREADS],
  "DET-FILE-004": ["received a program copied from another computer", SPREADS],
  "DET-DEFENSE-001": ["was told to turn off Windows Defender", HIDING],
  "DET-DEFENSE-002": ["was told to clear a Windows event log", HIDING],
  "DET-DEFENSE-003": ["is a Windows tool running under another name", HIDING],
  "DET-DEFENSE-004": ["was told to turn off Windows logging", HIDING],
  "DET-REG-003": ["turned off a part of Windows Defender", HIDING],
  "DET-REG-004": ["turned off or redirected Windows logging", HIDING],
  "DET-INJECT-001": ["started code inside another program", INSIDE],
  "DET-INJECT-002": ["put code into another program", INSIDE],
  "DET-UAC-001": ["turned off the Windows prompt that asks before giving administrator rights", RIGHTS],
  "DET-UAC-002": ["changed what a Windows command opens, a known way to get administrator rights without a prompt", RIGHTS],
  "DET-UAC-003": ["changed where Windows looks for its own folder, a known way to get administrator rights without a prompt", RIGHTS],
  "DET-UAC-004": ["used a fake Windows folder, a known way to get administrator rights without a prompt", RIGHTS],
  "DET-UAC-005": ["was started by {parent}, a Windows program that gets administrator rights without a prompt", RIGHTS],
  "DET-UAC-006": ["used a Windows update tool to write into the Windows folder", RIGHTS],
  "DET-IMPACT-001": ["was told to delete backups or turn off recovery", RECOVERY],
};
/** The second rule says the same thing in more detail. */
const COVERED_BY: Record<string, string> = {
  "DET-CRED-005": "DET-CRED-006",
  "DET-INJECT-001": "DET-INJECT-002",
  "DET-PERSIST-001": "DET-PERSIST-003",
};

const MAX_STEPS = 12;
const MAX_OTHERS = 4;
const MAX_DETAILS = 2;
const MAX_LENGTH = 160;
const OFFICE_FILE = /[^\\/"<>|:]+\.(?:doc|dot|xls|xlt|ppt|pot|pps)[a-z]?(?=["\s]|$)/i;
const WEB_ADDRESS = /\bhttps?:\/\/([^\s/"'<>()\\]+)/gi;

function clip(text: string) {
  return text.length > MAX_LENGTH ? `${text.slice(0, MAX_LENGTH - 1)}…` : text;
}

function join(items: string[]) {
  if (items.length < 3 && !items[0]?.includes(",")) return items.join(" and ");
  if (items.length < 2) return items.join("");
  return `${items.slice(0, -1).join(", ")}, and ${items[items.length - 1]}`;
}

function some(items: Iterable<string>) {
  const all = [...new Set(items)];
  const shown = all.slice(0, MAX_DETAILS).map(clip);
  return all.length > MAX_DETAILS ? `${shown.join(", ")} and ${all.length - MAX_DETAILS} more` : join(shown);
}

/** The file, setting, name or program that a rule matched. */
function subject(event: ApiSecurityEvent | undefined) {
  switch (event?.category) {
    case "file_creation": return event.file_path;
    case "registry_change": return event.registry_key;
    case "dns_query": return event.dns_query;
    case "remote_thread":
    case "process_access": return event.target_process;
    default: return null;
  }
}

function addresses(node: ApiProcessNode) {
  const decoded = node.detections.map((item) => item.evidence.decoded_command).filter((item) => typeof item === "string");
  return [node.command_line ?? "", ...decoded].flatMap((text) => [...text.matchAll(WEB_ADDRESS)].map((match) => match[1]));
}

function describeProcess(node: ApiProcessNode, parent: string | null, events: Map<string, ApiSecurityEvent>) {
  const ids = new Set(node.detections.map((item) => item.rule_id));
  const byText = Map.groupBy(
    node.detections.filter((item) => !ids.has(COVERED_BY[item.rule_id])),
    (item: ApiDetection) => RULES[item.rule_id]?.[0] ?? `matched the rule "${item.title}"`,
  );
  const named = new Set<string>();
  const did = [...byText].map(([text, items]) => {
    const subjects = items.map((item) => subject(events.get(item.event_id))).filter((item) => item !== null && item !== undefined);
    subjects.forEach((item) => named.add(item));
    return subjects.length ? `${text} (${some(subjects)})` : text;
  });
  // These rules are about the program that started it, so that comes first and is not said twice.
  const fromParent = did.findIndex((text) => text.includes("{parent}"));
  if (fromParent >= 0) did.unshift(did.splice(fromParent, 1)[0].replace("{parent}", () => parent ?? "another program"));
  const office = ids.has("DET-FILE-001") ? node.command_line?.match(OFFICE_FILE)?.[0].trim() : undefined;
  if (office) did.unshift(`opened ${clip(office)}`);

  const name = node.process ?? "An unknown program";
  const sentences = [`${name}${parent && fromParent < 0 ? `, started by ${parent},` : ""} ${join(did)}.`];
  const inCommand = addresses(node);
  if (inCommand.length) sentences.push(`Its command names ${some(inCommand)}.`);
  const created = node.activity.map((event) => event.file_path).filter((item) => item !== null && !named.has(item));
  if (created.length) sentences.push(`It created ${some(created as string[])}.`);
  const connected = node.connections.map((event) => event.destination_hostname ?? event.destination_ip).filter((item) => item !== null);
  if (connected.length) sentences.push(`It connected to ${some(connected)}.`);
  return sentences.join(" ");
}

/** The command without the folder of its program. */
function shortCommand(node: ApiProcessNode) {
  const options = node.command_line?.trim().replace(/^(?:"[^"]*"|\S+)\s*/, "") ?? "";
  return `${node.process ?? "An unknown program"} ${options}`.trim();
}

/** Explain an incident with fixed sentences. Every name in them comes from the log. */
export function summarizeIncident(detail: ApiIncidentDetail): IncidentSummary {
  const events = new Map(detail.events.map((event) => [event.event_id, event]));
  const parents: ApiProcessNode[] = [];
  const nodes = detail.process_tree.map((node) => {
    parents.length = Math.min(parents.length, node.depth);
    const parent = parents.at(-1)?.process ?? null;
    parents.push(node);
    const times = [node.timestamp, ...node.detections.map((item) => item.event_timestamp)].filter((item) => item !== null);
    return { node, parent, time: times.sort()[0] ?? "" };
  });

  const found = nodes.filter(({ node }) => node.detections.length).sort((a, b) => a.time.localeCompare(b.time));
  const counts = new Map<string, number>();
  for (const { node, parent } of found) {
    const text = describeProcess(node, parent, events);
    counts.set(text, (counts.get(text) ?? 0) + 1);
  }
  const steps = [...counts].map(([text, count]) => (count > 1 ? `${text} This happened ${count} times.` : text));
  const others = [...new Set(nodes
    .filter(({ node }, index) => node.in_incident && !node.detections.length
      // A command window that only started the next program adds nothing.
      && !(node.process?.toLowerCase() === "cmd.exe" && (nodes[index + 1]?.node.depth ?? 0) > node.depth))
    .map(({ node }) => shortCommand(node)))];
  const reasons = new Set(detail.detections.map((item) => RULES[item.rule_id]?.[1] ?? RUNS_CODE));
  const why = WHY_ORDER.filter((reason) => reasons.has(reason));

  return {
    steps: steps.length > MAX_STEPS ? [...steps.slice(0, MAX_STEPS), `${steps.length - MAX_STEPS} more steps are in the process tree.`] : steps,
    others: others.slice(0, MAX_OTHERS).map(clip),
    moreOthers: Math.max(others.length - MAX_OTHERS, 0),
    why: why.slice(0, 3),
  };
}

export function describeOthers({ others, moreOthers }: IncidentSummary) {
  return `${others.join("; ")}${moreOthers ? `; and ${moreOthers} more` : ""}`;
}
