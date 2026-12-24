// Drives the documentation tour; it never executes or sends endpoint commands.
const byId = (id) => document.getElementById(id);
const steps = ["profiles", "command", "result"];
const descriptions = {
  "baseline-audit":
    "Three checks for Defender allowlists, PowerShell logging, and App Control.",
  "endpoint-health-check":
    "Ten checks spanning protection, updates, hardware, storage, networking, and identity.",
  "rapid-triage":
    "Three entry points for support-bundle parsing, event triage, and Defender health. Review required inputs in each script’s help.",
};
const sample = {
  SchemaVersion: "2.0",
  ScriptName: "27-Defender-Health-Audit.ps1",
  Mode: "Audit",
  ComputerName: "DEMO-ENDPOINT",
  TimestampUtc: "2026-01-01T12:00:00Z",
  Result: "WARN",
  Findings: [
    {
      Code: "DEF-SignaturesOutOfDate",
      Severity: "Medium",
      Message: "DefenderSignaturesOutOfDate=True.",
    },
    {
      Code: "DEF-QuickScanOld",
      Severity: "Low",
      Message: "QuickScanAge=16 days (threshold 14).",
    },
  ],
  Summary: {
    Note: "Illustrative result for the browser tour; not an endpoint capture.",
  },
  Metadata: { Demo: true },
};
const parameterNotes = {
  Json: "Writes the v2 result as JSON.",
  Console: "Prints a readable summary to the console.",
  Csv: "Writes the CSV projection of the v2 result.",
  None: "Prints no summary. -PassThru returns the v2 result object.",
};
const formatArguments = {
  Json: "-OutputPath .\\result.json",
  Csv: "-OutputPath .\\result.csv",
  None: "-PassThru",
};
let profiles = [];
let activeStep = "profiles";
let copyReset;
const announce = (message) => {
  byId("announcement").textContent = message;
};
const selectedProfile = () =>
  profiles.find((profile) => profile.ProfileName === byId("profile").value);
const element = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
};
const definitions = (target, rows) => {
  byId(target).replaceChildren(
    ...rows.map(([term, detail]) => {
      const row = element("div");
      row.append(element("dt", "", term), element("dd", "", detail));
      return row;
    }),
  );
};

function renderCommand() {
  const profile = selectedProfile();
  if (!profile) return;
  const format = byId("output").value;
  const whatIf = byId("whatif").checked;
  byId("command-profile").textContent = `${profile.ProfileName}.json`;
  const more = [formatArguments[format], whatIf && "-WhatIf"].filter(Boolean);
  byId("command-text").textContent = [
    "pwsh -NoProfile -File .\\scripts\\00-Run-Profile.ps1 `",
    `  -ProfilePath .\\examples\\profiles\\${profile.ProfileName}.json \``,
    `  -RootPath . -Mode Audit -OutputFormat ${format}` +
      (more.length ? ` \`\n  ${more.join(" ")}` : ""),
  ].join("\n");
  definitions("command-key", [
    ["-ProfilePath", "The profile you reviewed in step 1."],
    ["-RootPath .", "The toolkit root that contains the scripts folder."],
    [
      "-Mode Audit",
      "Reads state. Remediation needs -Mode Remediate and confirmation.",
    ],
    [`-OutputFormat ${format}`, parameterNotes[format]],
    ...(formatArguments[format]?.startsWith("-OutputPath")
      ? [["-OutputPath", "The file it is written to."]]
      : []),
    ...(whatIf
      ? [["-WhatIf", "Previews orchestration. No capability runs; exit 2."]]
      : []),
  ]);
}

function renderStep(step) {
  const item = element("li");
  const match = /^(\d{2})-(.+)\.ps1$/.exec(step.Script);
  const script = element("span", "file", match ? match[2] : step.Script);
  const notes = [];
  if (step.Args.length)
    notes.push(
      `${step.Args.length} argument${step.Args.length === 1 ? "" : "s"}`,
    );
  if (step.DependsOn?.length) notes.push(`after ${step.DependsOn.join(", ")}`);
  if (notes.length) script.append(element("small", "", notes.join(", ")));
  item.append(
    element("span", "number", match ? match[1] : "--"),
    script,
    element("span", "", step.ContinueOnError ? "Run continues" : "Run stops"),
  );
  return item;
}

function renderProfile() {
  const profile = selectedProfile();
  const integrity = profile.Integrity || {};
  const hashes = Object.keys(integrity.ExpectedHashes || {}).length;
  const withArgs = profile.Steps.filter((step) => step.Args.length).length;
  byId("profile-description").textContent = descriptions[profile.ProfileName];
  definitions("profile-meta", [
    ["Mode", profile.Defaults?.Mode || "Audit"],
    ["Steps with arguments", withArgs ? String(withArgs) : "None"],
    ["Signature required", integrity.RequireSigned ? "Yes" : "No"],
    ["Pinned hashes", hashes ? String(hashes) : "None"],
  ]);
  byId("profile-meta").hidden = false;
  byId("integrity-notice").hidden = Boolean(integrity.RequireSigned || hashes);
  byId("script-list").replaceChildren(
    ...profile.Steps.map((step) => renderStep(step)),
  );
  byId("profile-json").textContent = JSON.stringify(profile, null, 2);
  renderCommand();
  renderWindow();
}

// The title bar names the file in view; the status bar says where it stands.
function renderWindow() {
  const profile = selectedProfile();
  byId("tour-title").textContent = {
    profiles: profile ? `${profile.ProfileName}.json` : "Profile",
    command: "PowerShell",
    result: "result.json",
  }[activeStep];
  byId("step-count").textContent = {
    profiles: profile
      ? `${profile.Steps.length} capabilities`
      : "No profile loaded",
    command: "Audit",
    result: "Fictional data",
  }[activeStep];
}

function showStep(step, focus = false) {
  activeStep = step;
  for (const name of steps) byId(name).hidden = name !== step;
  for (const button of document.querySelectorAll("[data-step]")) {
    if (button.dataset.step === step)
      button.setAttribute("aria-current", "step");
    else button.removeAttribute("aria-current");
  }
  byId("next-step").textContent = {
    profiles: "Prepare the command",
    command: "Read a sample result",
    result: "Back to profiles",
  }[step];
  renderWindow();
  announce(`Step ${steps.indexOf(step) + 1} of ${steps.length}`);
  if (focus) {
    const heading = byId(`${step}-title`);
    heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
    byId("workspace").scrollIntoView({ block: "start" });
  }
}

function renderSummary() {
  definitions("result-summary", [
    ["Capability", sample.ScriptName],
    ["Computer", sample.ComputerName],
    ["Mode", sample.Mode],
    ["Recorded", sample.TimestampUtc.replace("T", " ").replace("Z", " UTC")],
    ["Findings", `${sample.Findings.length} to review`],
  ]);
}

function renderFindings() {
  const matches = sample.Findings.filter(
    (finding) =>
      byId("severity").value === "all" ||
      finding.Severity === byId("severity").value,
  );
  const nodes = matches.map((finding) => {
    const article = element("article");
    article.dataset.severity = finding.Severity;
    const content = element("div");
    content.append(
      element("h4", "", finding.Code),
      element("p", "", finding.Message),
    );
    article.append(element("span", "severity", finding.Severity), content);
    return article;
  });
  if (!nodes.length) {
    const empty = element("p", "empty");
    empty.append(
      "No sample findings at this severity.",
      element("small", "", "Choose “All severities” to see both."),
    );
    nodes.push(empty);
  }
  byId("findings").replaceChildren(...nodes);
}

for (const button of document.querySelectorAll("[data-step]")) {
  button.addEventListener("click", () => showStep(button.dataset.step));
}
byId("next-step").addEventListener("click", () =>
  showStep(steps[(steps.indexOf(activeStep) + 1) % steps.length], true),
);
byId("profile").addEventListener("change", renderProfile);
byId("output").addEventListener("change", renderCommand);
byId("whatif").addEventListener("change", renderCommand);
byId("severity").addEventListener("change", () => {
  renderFindings();
  announce(
    `Showing ${byId("severity").selectedOptions[0].textContent.toLowerCase()}.`,
  );
});
byId("copy-command").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(byId("command-text").textContent);
    announce("Command copied. Review it before running on Windows.");
    const button = byId("copy-command");
    button.textContent = "Copied";
    clearTimeout(copyReset);
    copyReset = setTimeout(() => {
      button.textContent = "Copy command";
    }, 2000);
  } catch {
    announce(
      "Clipboard access is unavailable. Select and copy the command above.",
    );
  }
});
byId("download-result").addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(sample, null, 2) + "\n"], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "baselineops-sample-result.json";
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  announce("Sample JSON downloaded. It contains fictional endpoint data.");
});
byId("result-json").textContent = JSON.stringify(sample, null, 2);
renderSummary();
renderFindings();

async function loadProfiles() {
  try {
    const response = await fetch("profiles.json");
    if (!response.ok) throw new Error("Profile request failed");
    const data = await response.json();
    if (
      !Array.isArray(data) ||
      data.length !== 3 ||
      data.some(
        (profile) =>
          !Object.hasOwn(descriptions, profile.ProfileName) ||
          !Array.isArray(profile.Steps),
      )
    ) {
      throw new Error("Unexpected profile data");
    }
    profiles = data;
    byId("profile").replaceChildren(
      ...profiles.map(
        (profile) => new Option(profile.ProfileName, profile.ProfileName),
      ),
    );
    byId("profile").disabled = false;
    byId("copy-command").disabled = false;
    renderProfile();
  } catch {
    byId("profile").replaceChildren(new Option("Profiles unavailable"));
    byId("profile-description").textContent =
      "The example profiles could not be loaded.";
    byId("command-profile").textContent = "no profile";
    byId("script-list").replaceChildren(
      element(
        "li",
        "empty",
        "The execution order appears once the profiles load.",
      ),
    );
    renderWindow();
    byId("load-error").hidden = false;
    byId("command-text").textContent =
      "Command unavailable until the example profiles load.";
  }
}
byId("copy-command").disabled = true;
loadProfiles();

// The bars and the index are static HTML, so both also work without this script.
const rows = [...document.querySelectorAll("#index-rows tr")];
const bars = [...document.querySelectorAll("#bars a")];

function describeBar(bar) {
  const [number, script, purpose, modes] = byId(bar.hash.slice(1)).cells;
  byId("bar-name").textContent =
    `${number.textContent} ${script.textContent.trim()}`;
  byId("bar-purpose").textContent =
    `${purpose.textContent} Modes: ${modes.textContent}.`;
}

// One tab stop for all bars: the last one in focus. Arrow keys move along the line.
let tabStop = bars[0];
for (const bar of bars) {
  bar.tabIndex = bar === tabStop ? 0 : -1;
  bar.addEventListener("pointerenter", () => describeBar(bar));
  bar.addEventListener("focus", () => {
    tabStop.tabIndex = -1;
    tabStop = bar;
    tabStop.tabIndex = 0;
    describeBar(bar);
  });
  bar.addEventListener("click", () => {
    byId("index-filter").value = "";
    byId("index-modes").value = "all";
    filterIndex();
  });
}
byId("bars").addEventListener("keydown", (event) => {
  if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  const current = bars.indexOf(document.activeElement);
  const target = {
    ArrowLeft: current - 1,
    ArrowRight: current + 1,
    Home: 0,
    End: bars.length - 1,
  }[event.key];
  if (!bars[target]) return;
  event.preventDefault();
  bars[target].focus();
});

function filterIndex() {
  const words = byId("index-filter")
    .value.toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  const modes = byId("index-modes").value;
  let shown = 0;
  for (const row of rows) {
    const text = row.textContent.toLowerCase();
    row.hidden =
      (modes !== "all" && row.dataset.modes !== modes) ||
      !words.every((word) => text.includes(word));
    if (!row.hidden) shown += 1;
  }
  byId("index-empty").hidden = shown > 0;
  byId("index-count").textContent =
    shown === rows.length
      ? `${rows.length} capabilities`
      : `${shown} of ${rows.length} capabilities`;
}
byId("index-filter").addEventListener("input", filterIndex);
byId("index-modes").addEventListener("change", filterIndex);
byId("index-tools").hidden = false;
// Browsers can restore the filter on reload.
filterIndex();

// GitHub project Pages forks link back to their own repository by default.
if (location.hostname.endsWith(".github.io")) {
  const owner = location.hostname.slice(0, -".github.io".length);
  const repository = location.pathname.split("/").filter(Boolean)[0];
  if (/^[a-z\d-]+$/i.test(owner) && /^[\w.-]+$/.test(repository || "")) {
    const root = `https://github.com/${owner}/${repository}`;
    document.querySelector("[data-repo]").href = root;
    for (const link of document.querySelectorAll("[data-doc]")) {
      link.href = `${root}/blob/HEAD/${link.dataset.doc}`;
    }
  }
}
