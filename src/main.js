import "./style.css";


/*
 * DEHOUND FIELD INTELLIGENCE
 * Creator: Anonymous-beta (Chinedu)
 *
 * All provider configuration is centralized here.
 * The interface does not display provider URLs.
 */

const PROVIDERS = Object.freeze({
    email: "https://emailosint-6.onrender.com/scan/",

    threat: "https://nex-guard-api.vercel.app/api/scan",

    ip: "https://api.ipify.org?format=json",

    phone: "https://bank-check-eight.vercel.app/api/resolve?number="
});


const REQUEST_TIMEOUT = 25000;


const TOOL_CONFIG = Object.freeze({

    email: {
        heading: "Email intelligence",
        description:
            "Submit an email address to the connected intelligence service.",
        label: "EMAIL ADDRESS",
        placeholder: "name@example.com",
        button: "RUN SCAN",
        hint: "Enter an address you are permitted to investigate.",
        module: "01"
    },

    threat: {
        heading: "Threat scan",
        description:
            "Submit an indicator supported by the connected scanning service.",
        label: "INDICATOR",
        placeholder: "Enter a domain, IP, URL, or supported indicator",
        button: "SCAN INDICATOR",
        hint: "Use a public indicator you are permitted to inspect.",
        module: "02"
    },

    phone: {
        heading: "Nigerian phone lookup",
        description:
            "Submit a Nigerian mobile number to the configured lookup service.",
        label: "NIGERIAN PHONE NUMBER",
        placeholder: "08012345678",
        button: "LOOK UP NUMBER",
        hint: "Accepted formats include 08012345678 and +2348012345678.",
        module: "03"
    },

    ip: {
        heading: "Public IP address",
        description:
            "Retrieve the public IP address observed by the IP service.",
        label: "CONNECTION CHECK",
        placeholder: "No input required",
        button: "GET PUBLIC IP",
        hint: "The returned address is the public address seen by the service.",
        module: "04"
    }

});


const elements = {
    status: document.getElementById("system-status"),

    kicker: document.getElementById("tool-kicker"),

    heading: document.getElementById("tool-heading"),

    description: document.getElementById("tool-description"),

    label: document.getElementById("target-label"),

    input: document.getElementById("target"),

    button: document.getElementById("run-button"),

    hint: document.getElementById("input-hint"),

    badge: document.getElementById("ready-badge"),

    panel: document.getElementById("result-panel"),

    requestState: document.getElementById("request-state"),

    form: document.getElementById("lookup-form"),

    aboutButton: document.getElementById("about-button"),

    aboutDialog: document.getElementById("about-dialog"),

    closeAbout: document.getElementById("close-about")
};


let selectedTool = "email";

let activeController = null;

let requestSequence = 0;


/*
 * Safe DOM helpers.
 *
 * Provider responses are inserted as text rather than HTML.
 * This prevents returned strings from being interpreted as markup.
 */

function createElement(tag, className, text = "") {
    const element = document.createElement(tag);

    if (className) {
        element.className = className;
    }

    element.textContent = text;

    return element;
}


function clearPanel() {
    elements.panel.replaceChildren();
}


function setStatus(message) {
    elements.status.textContent = message;
}


function setRequestState(message) {
    elements.requestState.textContent = message;
}


function setReadyBadge(message, state = "ready") {
    elements.badge.replaceChildren();

    const dot = createElement("span", `badge-dot ${state}`);

    elements.badge.append(
        dot,
        document.createTextNode(message)
    );
}


function showEmptyState() {
    clearPanel();

    const wrapper = createElement("div", "result-empty");

    const symbol = createElement(
        "span",
        "empty-symbol",
        "⌁"
    );

    const content = createElement("div");

    content.append(
        createElement("strong", "", "Awaiting input"),
        createElement(
            "p",
            "",
            "Your results will appear here."
        )
    );

    wrapper.append(symbol, content);

    elements.panel.append(wrapper);
}


function showLoadingState() {
    clearPanel();

    const wrapper = createElement("div", "loading-state");

    const spinner = createElement("span", "spinner");

    const content = createElement("div");

    content.append(
        createElement(
            "strong",
            "",
            "Following the trail"
        ),

        createElement(
            "p",
            "",
            "Waiting for the service response..."
        )
    );

    wrapper.append(spinner, content);

    elements.panel.append(wrapper);
}


function showError(message) {
    clearPanel();

    const wrapper = createElement("div", "error-result");

    wrapper.append(
        createElement(
            "strong",
            "",
            "REQUEST DID NOT COMPLETE"
        ),

        createElement(
            "p",
            "",
            message
        ),

        createElement(
            "small",
            "",
            "Check the input or retry when the service is available."
        )
    );

    elements.panel.append(wrapper);

    setReadyBadge("ATTENTION", "error");

    setRequestState("REQUEST FAILED");
}


function showValidationError(message) {
    showError(message);

    setStatus("CHECK INPUT");
}


function formatJson(data) {
    return JSON.stringify(data, null, 2);
}


/*
 * Result renderer.
 *
 * The JSON response is shown as escaped plain text.
 * No provider HTML is executed.
 */

function showResult(data, toolName) {
    clearPanel();

    const wrapper = createElement("div", "result-content");

    const header = createElement("div", "result-top");

    header.append(
        createElement(
            "strong",
            "",
            TOOL_CONFIG[toolName].heading.toUpperCase()
        ),

        createElement(
            "span",
            "",
            "RESPONSE RECEIVED"
        )
    );

    const json = formatJson(data);

    const pre = createElement("pre", "result-json", json);

    const actions = createElement("div", "result-actions");

    const copyButton = createElement(
        "button",
        "copy-button",
        "COPY RESULTS ↗"
    );

    copyButton.type = "button";

    copyButton.addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(json);

            copyButton.textContent = "COPIED ✓";

        } catch {
            copyButton.textContent = "COPY UNAVAILABLE";
        }
    });

    actions.append(copyButton);

    wrapper.append(header, pre, actions);

    elements.panel.append(wrapper);

    setReadyBadge("COMPLETE", "ready");

    setRequestState("RESPONSE RECEIVED");
}


/*
 * Request helper.
 *
 * Handles timeouts, network errors, HTTP failures,
 * malformed JSON, and empty responses.
 */

async function requestJson(url, options = {}) {
    const controller = new AbortController();

    activeController = controller;

    const timeout = setTimeout(() => {
        controller.abort();
    }, REQUEST_TIMEOUT);

    try {
        const response = await fetch(url, {
            ...options,

            signal: controller.signal,

            headers: {
                Accept: "application/json",

                ...(options.headers || {})
            }
        });

        const raw = await response.text();

        let data;

        try {
            data = raw ? JSON.parse(raw) : {};

        } catch {
            data = {
                response_text: raw.slice(0, 12000)
            };
        }

        if (!response.ok) {
            const message =
                data?.message ||
                data?.error ||
                `The service returned HTTP ${response.status}.`;

            throw new Error(message);
        }

        return data;

    } finally {
        clearTimeout(timeout);

        if (activeController === controller) {
            activeController = null;
        }
    }
}


/*
 * Input normalization.
 *
 * Accepts common Nigerian mobile-number formats.
 *
 * This validates formatting only. It does not verify that
 * a number is active, assigned, or owned by a particular person.
 */

function normalizeNigerianPhone(value) {
    const cleaned = value
        .trim()
        .replace(/[\s().-]/g, "");

    let localNumber = cleaned;

    if (cleaned.startsWith("+234")) {
        localNumber = "0" + cleaned.slice(4);

    } else if (cleaned.startsWith("234")) {
        localNumber = "0" + cleaned.slice(3);
    }

    /*
     * Nigerian mobile format:
     * 0 followed by a valid mobile prefix and eight digits.
     */

    if (!/^0[789][01]\d{8}$/.test(localNumber)) {
        return null;
    }

    return localNumber;
}


function validateEmail(value) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}


/*
 * Tool selection.
 */

function selectTool(name) {
    if (!TOOL_CONFIG[name]) {
        return;
    }

    if (activeController) {
        activeController.abort();
        activeController = null;
    }

    requestSequence++;

    selectedTool = name;

    const config = TOOL_CONFIG[name];

    document.querySelectorAll("[data-tool]").forEach(button => {
        const active = button.dataset.tool === name;

        button.classList.toggle("active", active);

        button.setAttribute(
            "aria-pressed",
            String(active)
        );
    });

    elements.kicker.textContent = `MODULE / ${config.module}`;

    elements.heading.textContent = config.heading;

    elements.description.textContent = config.description;

    elements.label.textContent = config.label;

    elements.input.placeholder = config.placeholder;

    elements.input.value = "";

    elements.input.disabled = name === "ip";

    elements.input.required = name !== "ip";

    elements.hint.textContent = config.hint;

    elements.button.replaceChildren(
        document.createTextNode(config.button + " "),

        createElement("span", "", "↗")
    );

    elements.button.disabled = false;

    setStatus("SYSTEM READY");

    setReadyBadge("READY");

    setRequestState("NO ACTIVE REQUEST");

    showEmptyState();
}


document.querySelectorAll("[data-tool]").forEach(button => {
    button.addEventListener("click", () => {
        selectTool(button.dataset.tool);
    });
});


/*
 * Request builders.
 *
 * The email and threat request formats below are initial
 * assumptions because the providers' exact API contracts
 * have not yet been verified.
 */

function buildRequest(tool, value) {
    switch (tool) {
        case "email":
            return {
                url: PROVIDERS.email,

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

        case "threat":
            return {
                url: PROVIDERS.threat,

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

        case "phone":
            return {
                url:
                    PROVIDERS.phone +
                    encodeURIComponent(value),

                options: {
                    method: "GET"
                }
            };

        case "ip":
            return {
                url: PROVIDERS.ip,

                options: {
                    method: "GET"
                }
            };

        default:
            throw new Error("Unknown tool selected.");
    }
}


/*
 * Main submission handler.
 */

elements.form.addEventListener("submit", async event => {
    event.preventDefault();

    const tool = selectedTool;

    const value = elements.input.value.trim();

    if (tool !== "ip" && !value) {
        showValidationError("Enter a value before starting.");

        if (!elements.input.disabled) {
            elements.input.focus();
        }

        return;
    }

    if (tool === "email" && !validateEmail(value)) {
        showValidationError(
            "Enter a valid email address, such as name@example.com."
        );

        elements.input.focus();

        return;
    }

    let normalizedValue = value;

    if (tool === "phone") {
        normalizedValue = normalizeNigerianPhone(value);

        if (!normalizedValue) {
            showValidationError(
                "Enter a valid Nigerian mobile number, such as 08012345678 or +2348012345678."
            );

            elements.input.focus();

            return;
        }
    }

    if (tool === "threat") {
        if (value.length > 2048) {
            showValidationError(
                "The submitted indicator is too long."
            );

            return;
        }
    }

    const requestId = ++requestSequence;

    setStatus("SCANNING");

    setReadyBadge("WORKING", "loading");

    setRequestState("REQUEST IN PROGRESS");

    elements.button.disabled = true;

    elements.button.textContent = "WORKING...";

    showLoadingState();

    try {
        const request = buildRequest(
            tool,
            normalizedValue
        );

        const data = await requestJson(
            request.url,
            request.options
        );

        /*
         * Ignore results from an older request or
         * a module the user has since left.
         */

        if (
            requestId !== requestSequence ||
            selectedTool !== tool
        ) {
            return;
        }

        let output = data;

        if (tool === "phone") {
            output = {
                lookup_type: "Nigerian phone number",

                queried_number: normalizedValue,

                provider_response: data
            };
        }

        showResult(output, tool);

        setStatus("SYSTEM READY");

    } catch (error) {
        if (
            requestId !== requestSequence ||
            selectedTool !== tool
        ) {
            return;
        }

        let message;

        if (error.name === "AbortError") {
            message =
                "The request timed out or was cancelled. Retry the operation.";

        } else if (
            error instanceof TypeError
        ) {
            message =
                "A network or browser connection error occurred. The service may be unavailable or may not permit direct browser requests.";

        } else {
            message =
                error.message ||
                "An unexpected error occurred.";
        }

        showError(message);

        setStatus("SYSTEM READY");

    } finally {
        if (
            requestId === requestSequence &&
            selectedTool === tool
        ) {
            elements.button.disabled = false;

            elements.button.replaceChildren(
                document.createTextNode(
                    TOOL_CONFIG[tool].button + " "
                ),

                createElement("span", "", "↗")
            );
        }
    }
});


/*
 * Creator dialog.
 */

elements.aboutButton.addEventListener("click", () => {
    elements.aboutDialog.showModal();
});


elements.closeAbout.addEventListener("click", () => {
    elements.aboutDialog.close();
});


elements.aboutDialog.addEventListener("click", event => {
    if (event.target === elements.aboutDialog) {
        elements.aboutDialog.close();
    }
});


document.addEventListener("keydown", event => {
    if (
        event.key === "Escape" &&
        elements.aboutDialog.open
    ) {
        elements.aboutDialog.close();
    }
});


/*
 * Start application.
 */

selectTool("email");