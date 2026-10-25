import "./style.css";

/*
 * DEHOUND — Field Intelligence v2
 * Creator: Anonymous-beta (Chinedu)
 *
 * Modules:
 * 1. Email OSINT
 * 2. Threat Scan
 * 3. Nigerian Phone Lookup
 * 4. Public IP
 * 5. Username Search
 * 6. Page Inspector
 * 7. Web Research
 */

const API = {
  email: "https://emailosint-6.onrender.com/scan/",
  threat: "https://nex-guard-api.vercel.app/api/scan",
  ip: "https://api.ipify.org?format=json",
  phone: "https://bank-check-eight.vercel.app/api/resolve?number="
};

const SITES = [
  ["GitHub", "https://github.com/"],
  ["GitLab", "https://gitlab.com/"],
  ["Reddit", "https://www.reddit.com/user/"],
  ["Medium", "https://medium.com/@"],
  ["Dev.to", "https://dev.to/"],
  ["CodePen", "https://codepen.io/"],
  ["Keybase", "https://keybase.io/"],
  ["Hacker News", "https://news.ycombinator.com/user?id="]
];

const TOOLS = {
  email: [
    "Email intelligence",
    "Review public signals associated with an email address.",
    "EMAIL ADDRESS",
    "name@example.com",
    "Run email scan",
    "Only investigate addresses you have a legitimate reason to check.",
    "01",
    true
  ],

  threat: [
    "Threat scan",
    "Inspect a supported public indicator using the connected scanning service.",
    "INDICATOR",
    "Domain, IP address or supported URL",
    "Scan indicator",
    "Submit public indicators you are authorized to investigate.",
    "02",
    true
  ],

  phone: [
    "Nigerian phone lookup",
    "Look up available information for a Nigerian phone number.",
    "PHONE NUMBER",
    "08012345678 or +2348012345678",
    "Look up number",
    "A lookup is not proof of identity, ownership or current activity.",
    "03",
    true
  ],

  ip: [
    "Public IP address",
    "Check the public IP address observed by the connected service.",
    "CONNECTION CHECK",
    "No input required",
    "Check public IP",
    "VPNs and proxies may change the address observed by the service.",
    "04",
    false
  ],

  username: [
    "Username search",
    "Check a curated set of public profile URLs for a username lead.",
    "USERNAME",
    "Enter a username",
    "Check public profiles",
    "Results are leads only. Sites may block automated checks or show misleading status codes.",
    "05",
    true
  ],

  webpage: [
    "Page inspector",
    "Review a public page URL and its basic metadata.",
    "PUBLIC WEBPAGE URL",
    "https://example.com/page",
    "Inspect page",
    "Direct extraction depends on the site's CORS policy. This tool does not bypass access controls.",
    "06",
    true
  ],

  research: [
    "Web research",
    "Build targeted searches for public information across selected search engines.",
    "RESEARCH QUERY",
    "Topic, organization, domain or public username",
    "Build search plan",
    "Search links open in your browser; this module does not claim to crawl the whole web.",
    "07",
    true
  ]
};

const $ = id => document.getElementById(id);

const ui = {
  status: $("system-status"),
  dot: $("status-dot"),
  kicker: $("tool-kicker"),
  heading: $("tool-heading"),
  description: $("tool-description"),
  label: $("target-label"),
  input: $("target"),
  button: $("run-button"),
  hint: $("input-hint"),
  badge: $("ready-badge"),
  panel: $("result-panel"),
  state: $("request-state"),
  form: $("lookup-form"),
  about: $("about-button"),
  dialog: $("about-dialog"),
  close: $("close-about"),
  report: $("report-number")
};

let selected = "email";
let controller = null;
let sequence = 0;
let reportCount = 1;
let copyReport = "";

const make = (tag, cls = "", text = "") => {
  const element = document.createElement(tag);

  if (cls) {
    element.className = cls;
  }

  if (text !== null && text !== undefined) {
    element.textContent = String(text);
  }

  return element;
};

function status(text, mode = "ready") {
  ui.status.textContent = text;

  ui.dot.classList.toggle(
    "status-busy",
    mode === "busy"
  );

  ui.dot.classList.toggle(
    "status-error",
    mode === "error"
  );
}

function badge(text, mode = "ready") {
  ui.badge.replaceChildren();

  const dot = make(
    "span",
    `badge-dot ${
      mode === "busy"
        ? "loading"
        : mode === "error"
          ? "error"
          : ""
    }`
  );

  ui.badge.append(
    dot,
    document.createTextNode(" " + text)
  );
}

function state(text) {
  ui.state.textContent = text;
}

function empty() {
  ui.panel.replaceChildren();

  const box = make("div", "result-empty");
  const copy = make("div");

  box.append(
    make("span", "empty-symbol", "⌁")
  );

  copy.append(
    make("strong", "", "Ready when you are"),
    make(
      "p",
      "",
      "Run a module to see a clear, readable report here."
    )
  );

  box.append(copy);
  ui.panel.append(box);
}

function loading() {
  ui.panel.replaceChildren();

  const box = make("div", "loading-state");
  const copy = make("div");

  copy.append(
    make("strong", "", "Working on your request"),
    make(
      "p",
      "",
      "Collecting the response and organizing the report…"
    )
  );

  box.append(
    make("span", "spinner"),
    copy
  );

  ui.panel.append(box);
}

function error(message) {
  ui.panel.replaceChildren();

  const box = make("div", "error-result");

  box.append(
    make(
      "strong",
      "",
      "We couldn’t complete that request"
    ),
    make("p", "", message),
    make(
      "small",
      "",
      "Check the value and connection, then retry. Provider availability and site policies can vary."
    )
  );

  ui.panel.append(box);

  badge("ATTENTION", "error");
  state("REQUEST FAILED");
  status("SYSTEM READY");
}

function human(key) {
  const known = {
    ip: "IP address",
    ip_address: "IP address",
    email: "Email address",
    phone: "Phone number",
    phone_number: "Phone number",
    number: "Phone number",
    status: "Status",
    success: "Successful",
    message: "Message",
    error: "Error",
    result: "Result",
    results: "Results",
    data: "Data",
    country: "Country",
    country_code: "Country code",
    carrier: "Network / carrier",
    operator: "Network / carrier",
    line_type: "Line type",
    valid: "Valid",
    disposable: "Disposable address",
    domain: "Domain",
    hostname: "Host name",
    url: "URL",
    score: "Risk score",
    risk: "Risk assessment",
    reputation: "Reputation",
    detections: "Detections",
    engines: "Engines",
    query: "Query",
    queried_number: "Number checked",
    lookup_type: "Lookup type",
    response_text: "Response",
    provider_response: "Provider response"
  };

  const original = String(key);
  const lower = original.toLowerCase();

  if (known[lower]) {
    return known[lower];
  }

  return original
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/\b\w/g, char => char.toUpperCase());
}

function scalar(value) {
  if (
    value === null ||
    value === undefined ||
    value === ""
  ) {
    return "Not provided";
  }

  if (typeof value === "boolean") {
    return value ? "Yes" : "No";
  }

  if (typeof value === "number") {
    return String(value);
  }

  if (typeof value === "string") {
    return value;
  }

  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function tone(key, value) {
  const k = String(key).toLowerCase();

  const s =
    typeof value === "string"
      ? value.toLowerCase()
      : "";

  if (typeof value === "boolean") {
    if (
      /success|valid|safe|clean|found|verified|reachable/.test(k)
    ) {
      return value ? "good" : "warn";
    }

    if (
      /malicious|threat|blocked|disposable|fraud|abuse|breach|risky|suspicious/.test(k)
    ) {
      return value ? "bad" : "good";
    }
  }

  if (
    /malicious|dangerous|high risk|critical|fraud|suspicious|blocked/.test(s)
  ) {
    return "bad";
  }

  if (
    /safe|clean|no threat|low risk|success|valid/.test(s)
  ) {
    return "good";
  }

  return "";
}

function flatten(value, prefix = "", output = [], depth = 0) {
  if (depth > 5 || output.length >= 100) {
    return output;
  }

  if (Array.isArray(value)) {
    if (value.length === 0) {
      output.push([
        prefix || "Items",
        "No items returned",
        ""
      ]);

      return output;
    }

    const simpleArray = value.every(
      item =>
        item === null ||
        ["string", "number", "boolean"].includes(
          typeof item
        )
    );

    if (simpleArray) {
      output.push([
        prefix || "Items",
        value.map(scalar).join(", "),
        ""
      ]);

      return output;
    }

    value.slice(0, 30).forEach((item, index) => {
      const label = `${prefix || "Item"} ${index + 1}`;

      if (item && typeof item === "object") {
        flatten(item, label, output, depth + 1);
      } else {
        output.push([label, item, ""]);
      }
    });

    return output;
  }

  if (value && typeof value === "object") {
    const entries = Object.entries(value);

    if (entries.length === 0) {
      output.push([
        prefix || "Result",
        "No details returned",
        ""
      ]);
    }

    entries.forEach(([key, child]) => {
      const label = prefix
        ? `${prefix} · ${human(key)}`
        : human(key);

      if (child && typeof child === "object") {
        flatten(child, label, output, depth + 1);
      } else {
        output.push([label, child, key]);
      }
    });

    return output;
  }

  output.push([
    prefix || "Result",
    value,
    ""
  ]);

  return output;
}

function summary(data, rows) {
  const cards = [];

  function add(label, value, key) {
    if (
      value === null ||
      value === undefined ||
      value === "" ||
      typeof value === "object"
    ) {
      return;
    }

    if (cards.some(card => card.label === label)) {
      return;
    }

    cards.push({
      label,
      value,
      tone: tone(key || label, value)
    });
  }

  if (
    data &&
    typeof data === "object" &&
    !Array.isArray(data)
  ) {
    const priority = [
      "status",
      "success",
      "valid",
      "risk",
      "risk_score",
      "score",
      "reputation",
      "ip",
      "ip_address",
      "email",
      "phone",
      "phone_number",
      "country",
      "carrier",
      "message"
    ];

    const keys = Object.keys(data);

    priority.forEach(wanted => {
      const key = keys.find(
        candidate => candidate.toLowerCase() === wanted
      );

      if (key && cards.length < 4) {
        add(human(key), data[key], key);
      }
    });
  }

  if (cards.length < 2) {
    rows.forEach(([label, value, key]) => {
      if (cards.length < 4) {
        add(label, value, key);
      }
    });
  }

  return cards.slice(0, 4);
}

function safeValue(parent, value) {
  if (
    typeof value === "string" &&
    /^https?:\/\/\S+$/i.test(value)
  ) {
    const link = make("a", "", value);

    link.href = value;
    link.target = "_blank";
    link.rel = "noopener noreferrer";

    parent.append(link);
    return;
  }

  parent.textContent = scalar(value);

  if (parent.textContent === "Not provided") {
    parent.classList.add("empty");
  }
}

async function copyText(text) {
  if (
    navigator.clipboard &&
    window.isSecureContext
  ) {
    return navigator.clipboard.writeText(text);
  }

  const area = make("textarea");

  area.value = text;
  area.readOnly = true;
  area.style.position = "fixed";
  area.style.opacity = "0";

  document.body.append(area);

  area.select();

  const success = document.execCommand("copy");

  area.remove();

  if (!success) {
    throw new Error("Clipboard unavailable");
  }
}

function render(title, data, options = {}) {
  ui.panel.replaceChildren();

  const wrapper = make("div", "result-content");
  const header = make("div", "result-top");

  header.append(
    make(
      "strong",
      "",
      title.toUpperCase() + " REPORT"
    ),
    make(
      "span",
      "",
      options.status || "✓ RESPONSE RECEIVED"
    )
  );

  wrapper.append(header);

  const rows = options.rows || flatten(data);
  const cards = summary(data, rows);

  if (cards.length) {
    const grid = make("div", "result-summary");

    cards.forEach(card => {
      const stat = make("div", "result-stat");

      stat.append(
        make("span", "stat-label", card.label),
        make(
          "span",
          `stat-value ${card.tone}`,
          scalar(card.value)
        )
      );

      grid.append(stat);
    });

    wrapper.append(grid);
  }

  if (options.intro) {
    wrapper.append(
      make("p", "report-intro", options.intro)
    );
  }

  const details = make("div", "result-details");

  details.append(
    make("p", "details-title", "RESULT DETAILS")
  );

  rows.forEach(([label, value, key]) => {
    const row = make("div", "result-row");

    const val = make(
      "div",
      `result-value ${tone(key || label, value)}`
    );

    row.append(
      make("div", "result-key", label)
    );

    safeValue(val, value);

    row.append(val);
    details.append(row);
  });

  wrapper.append(details);

  const actions = make("div", "result-actions");
  const copy = make(
    "button",
    "copy-button",
    "Copy readable report"
  );

  copy.type = "button";

  copy.addEventListener("click", async () => {
    try {
      await copyText(copyReport);
      copy.textContent = "Copied ✓";
    } catch {
      copy.textContent = "Copy unavailable";
    }
  });

  actions.append(copy);
  wrapper.append(actions);

  if (options.raw !== false) {
    const technical = document.createElement("details");

    technical.className = "raw-details";

    technical.append(
      make("summary", "", "View technical response"),
      make(
        "pre",
        "",
        JSON.stringify(data, null, 2)
      )
    );

    wrapper.append(technical);
  }

  ui.panel.append(wrapper);

  badge("COMPLETE");
  state("REPORT READY");
  status("SYSTEM READY");
}

function report(title, data, options = {}) {
  const rows = options.rows || flatten(data);

  copyReport =
    title +
    " report\n\n" +
    rows
      .map(([label, value]) => `${label}: ${scalar(value)}`)
      .join("\n");

  render(title, data, {
    ...options,
    rows
  });

  ui.report.textContent = String(reportCount++)
    .padStart(3, "0");
}

async function requestJson(url, options = {}) {
  const currentController = new AbortController();

  controller = currentController;

  const timer = setTimeout(
    () => currentController.abort(),
    25000
  );

  try {
    const response = await fetch(url, {
      ...options,

      signal: currentController.signal,

      headers: {
        Accept: "application/json",
        ...(options.headers || {})
      }
    });

    const text = await response.text();

    let data;

    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = {
        response_text: text.slice(0, 10000)
      };
    }

    if (!response.ok) {
      throw new Error(
        data?.message ||
        data?.error ||
        `Service returned HTTP ${response.status}.`
      );
    }

    return data;
  } finally {
    clearTimeout(timer);

    if (controller === currentController) {
      controller = null;
    }
  }
}

function normalizePhone(value) {
  const clean = value
    .trim()
    .replace(/[\s().-]/g, "");

  let number = clean;

  if (clean.startsWith("+234")) {
    number = "0" + clean.slice(4);
  } else if (clean.startsWith("234")) {
    number = "0" + clean.slice(3);
  }

  return /^0[789][01]\d{8}$/.test(number)
    ? number
    : null;
}

function validPublicUrl(value) {
  try {
    const url = new URL(value);

    return (
      ["http:", "https:"].includes(url.protocol) &&
      ![
        "localhost",
        "127.0.0.1",
        "::1"
      ].includes(url.hostname.toLowerCase()) &&
      !url.username &&
      !url.password
    );
  } catch {
    return false;
  }
}

function apiRequest(tool, value) {
  if (tool === "email") {
    return {
      url: API.email,

      options: {
        method: "POST",

        headers: {
          "Content-Type": "application/json"
        },

        body: JSON.stringify({
          email: value
        })
      }
    };
  }

  if (tool === "threat") {
    return {
      url: API.threat,

      options: {
        method: "POST",

        headers: {
          "Content-Type": "application/json"
        },

        body: JSON.stringify({
          target: value,
          indicator: value
        })
      }
    };
  }

  if (tool === "phone") {
    return {
      url: API.phone + encodeURIComponent(value),

      options: {
        method: "GET"
      }
    };
  }

  return {
    url: API.ip,

    options: {
      method: "GET"
    }
  };
}

function choose(tool) {
  if (!TOOLS[tool]) {
    return;
  }

  if (controller) {
    controller.abort();
  }

  controller = null;
  sequence++;
  selected = tool;

  const config = TOOLS[tool];

  document.querySelectorAll("[data-tool]").forEach(button => {
    const active = button.dataset.tool === tool;

    button.classList.toggle("active", active);

    button.setAttribute(
      "aria-pressed",
      String(active)
    );
  });

  ui.kicker.textContent = "MODULE / " + config[6];
  ui.heading.textContent = config[0];
  ui.description.textContent = config[1];
  ui.label.textContent = config[2];

  ui.input.value = "";
  ui.input.placeholder = config[3];
  ui.input.disabled = !config[7];
  ui.input.required = config[7];
  ui.input.type = "text";
  ui.input.autocomplete = "off";

  ui.hint.textContent = config[5];

  ui.button.disabled = false;

  ui.button.replaceChildren(
    document.createTextNode(config[4] + " "),
    make("span", "", "↗")
  );

  status("SYSTEM READY");
  badge("READY");
  state("NO ACTIVE REQUEST");

  copyReport = "";

  empty();
}

document.querySelectorAll("[data-tool]").forEach(button => {
  button.addEventListener("click", () => {
    choose(button.dataset.tool);

    if (window.innerWidth < 700) {
      $("workspace").scrollIntoView({
        behavior: "smooth",
        block: "start"
      });
    }
  });
});

async function runApi(tool, value, requestId) {
  const request = apiRequest(tool, value);

  let data = await requestJson(
    request.url,
    request.options
  );

  if (
    requestId !== sequence ||
    tool !== selected
  ) {
    return;
  }

  if (tool === "phone") {
    data = {
      lookup_type: "Nigerian phone number",
      queried_number: value,
      provider_response: data
    };
  }

  if (
    tool === "ip" &&
    (!data || typeof data !== "object")
  ) {
    data = {
      ip_address: data
    };
  }

  report(TOOLS[tool][0], data);
}

function usernameSearch(value) {
  const username = value.trim();

  if (!/^[a-zA-Z0-9_.-]{2,39}$/.test(username)) {
    throw new Error(
      "Use 2–39 letters, numbers, dots, underscores or hyphens."
    );
  }

  const rows = [
    ["Username", username, ""],
    ["Sites listed", SITES.length, ""],
    [
      "Verification",
      "Open each profile link to confirm manually.",
      ""
    ],

    ...SITES.map(([site, base]) => [
      site + " profile",
      base + encodeURIComponent(username),
      ""
    ]),

    [
      "Important limitation",
      "Profile URL checks are leads only. Redirects, login walls, removed profiles and rate limits can affect results.",
      ""
    ]
  ];

  const data = {
    username,

    sites: SITES.map(site => site[0]),

    method: "Curated public profile URL review",

    identity_verified: false
  };

  report("Username search", data, {
    rows,

    intro:
      "Possible profile leads only. Similar usernames can belong to different people.",

    raw: false
  });

  const actions = make("div", "result-actions");

  SITES.forEach(([site, base]) => {
    const link = make(
      "a",
      "copy-button",
      "Open " + site + " ↗"
    );

    link.href = base + encodeURIComponent(username);
    link.target = "_blank";
    link.rel = "noopener noreferrer";

    link.style.textDecoration = "none";
    link.style.display = "inline-flex";
    link.style.alignItems = "center";

    actions.append(link);
  });

  ui.panel
    .querySelector(".result-content")
    ?.append(actions);
}

function pageInspector(value) {
  if (!validPublicUrl(value)) {
    throw new Error(
      "Enter a valid public http:// or https:// URL without embedded credentials."
    );
  }

  const url = new URL(value);

  const data = {
    submitted_url: url.href,
    host: url.hostname,
    protocol: url.protocol.replace(":", "").toUpperCase(),
    path: url.pathname || "/",

    status:
      "Direct page extraction depends on the target website's CORS policy."
  };

  const rows = [
    ["Submitted URL", url.href, ""],
    ["Host", url.hostname, ""],
    ["Protocol", data.protocol, ""],
    ["Path", data.path, ""],

    [
      "Query parameters",
      url.search ? url.search.slice(1) : "None",
      ""
    ],

    [
      "Inspection status",
      "This browser cannot read arbitrary external HTML unless the site allows cross-origin access.",
      ""
    ],

    [
      "Next step",
      "Open the page in a new tab to inspect it directly.",
      ""
    ]
  ];

  report("Page inspector", data, {
    rows,

    intro:
      "This module does not bypass access controls or claim to extract page contents when the browser is blocked.",

    raw: false
  });

  const actions = make("div", "result-actions");

  const link = make(
    "a",
    "copy-button",
    "Open page ↗"
  );

  link.href = url.href;
  link.target = "_blank";
  link.rel = "noopener noreferrer";

  link.style.textDecoration = "none";
  link.style.display = "inline-flex";

  actions.append(link);

  ui.panel
    .querySelector(".result-content")
    ?.append(actions);
}

function research(value) {
  const query = value.trim();

  if (query.length < 2 || query.length > 300) {
    throw new Error(
      "Enter a query between 2 and 300 characters."
    );
  }

  const searches = [
    [
      "Google",
      `https://www.google.com/search?q=${encodeURIComponent(query)}`
    ],

    [
      "Bing",
      `https://www.bing.com/search?q=${encodeURIComponent(query)}`
    ],

    [
      "DuckDuckGo",
      `https://duckduckgo.com/?q=${encodeURIComponent(query)}`
    ],

    [
      "Exact phrase",
      `https://www.google.com/search?q=${encodeURIComponent('"' + query + '"')}`
    ],

    [
      "Selected public profiles",
      `https://www.google.com/search?q=${encodeURIComponent(
        query + " site:github.com OR site:reddit.com OR site:medium.com"
      )}`
    ]
  ];

  const rows = [
    ["Query", query, ""],

    [
      "Method",
      "Search engine queries across indexed public pages",
      ""
    ],

    ...searches.map(([name, url]) => [
      name,
      url,
      ""
    ])
  ];

  report(
    "Web research",

    {
      query,

      search_engines: searches.map(item => item[0]),

      autonomous_crawl: false
    },

    {
      rows,

      intro:
        "A targeted search plan for public information. Results may be incomplete or outdated.",

      raw: false
    }
  );

  const actions = make("div", "result-actions");

  searches.forEach(([name, url]) => {
    const link = make(
      "a",
      "copy-button",
      "Search " + name + " ↗"
    );

    link.href = url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";

    link.style.textDecoration = "none";
    link.style.display = "inline-flex";

    actions.append(link);
  });

  ui.panel
    .querySelector(".result-content")
    ?.append(actions);
}

ui.form.addEventListener("submit", async event => {
  event.preventDefault();

  const tool = selected;
  const value = ui.input.value.trim();

  if (TOOLS[tool][7] && !value) {
    error("Enter a value before starting.");
    ui.input.focus();
    return;
  }

  if (
    tool === "email" &&
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)
  ) {
    error(
      "Enter a valid email address, such as name@example.com."
    );

    ui.input.focus();
    return;
  }

  let target = value;

  if (tool === "phone") {
    target = normalizePhone(value);

    if (!target) {
      error(
        "Enter a Nigerian mobile number such as 08012345678 or +2348012345678."
      );

      ui.input.focus();
      return;
    }
  }

  if (tool === "threat" && value.length > 2048) {
    error("The indicator is too long.");
    return;
  }

  if (tool === "username") {
    try {
      usernameSearch(value);
    } catch (exception) {
      error(exception.message);
    }

    return;
  }

  if (tool === "webpage") {
    try {
      pageInspector(value);
    } catch (exception) {
      error(exception.message);
    }

    return;
  }

  if (tool === "research") {
    try {
      research(value);
    } catch (exception) {
      error(exception.message);
    }

    return;
  }

  const requestId = ++sequence;

  status("SCANNING", "busy");
  badge("WORKING", "busy");
  state("REQUEST IN PROGRESS");

  ui.button.disabled = true;
  ui.button.textContent = "Working…";

  loading();

  try {
    await runApi(tool, target, requestId);
  } catch (exception) {
    if (
      requestId !== sequence ||
      tool !== selected
    ) {
      return;
    }

    let message;

    if (exception.name === "AbortError") {
      message =
        "The request timed out or was cancelled. Please retry.";
    } else if (exception instanceof TypeError) {
      message =
        "A network or browser error occurred. The provider may be unavailable or may block browser requests.";
    } else {
      message =
        exception.message ||
        "An unexpected error occurred.";
    }

    error(message);
  } finally {
    if (
      requestId === sequence &&
      tool === selected
    ) {
      ui.button.disabled = false;

      ui.button.replaceChildren(
        document.createTextNode(TOOLS[tool][4] + " "),
        make("span", "", "↗")
      );
    }
  }
});

ui.about.addEventListener("click", () => {
  ui.dialog.showModal();
});

ui.close.addEventListener("click", () => {
  ui.dialog.close();
});

ui.dialog.addEventListener("click", event => {
  if (event.target === ui.dialog) {
    ui.dialog.close();
  }
});

choose("email");