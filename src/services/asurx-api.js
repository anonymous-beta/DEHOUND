
/**
 * DEHOUND — ASURX API Integration Layer
 * Creator: Anonymous-beta (Chinedu)
 *
 * This is an isolated provider adapter.
 * It does not replace existing DEHOUND services.
 *
 * Only public-information and legitimate utility
 * integrations are exposed here.
 */

const BASE_URL = "https://asurxosint.asurpapa.workers.dev";

const TIMEOUT_MS = 20000;
const MAX_RESPONSE_SIZE = 1024 * 1024;

const ROUTES = Object.freeze({
  github: {
    path: "/api/github",
    parameter: "q",
    label: "GitHub Search",
    validate: validateText
  },

  ipV1: {
    path: "/api/ip-v1",
    parameter: "query",
    label: "IP Intelligence V1",
    validate: validateIp
  },

  ipV2: {
    path: "/api/ip-v2",
    parameter: "ip",
    label: "IP Intelligence V2",
    validate: validateIp
  },

  ipV3: {
    path: "/api/ip-v3",
    parameter: "ip",
    label: "IP Intelligence V3",
    validate: validateIp
  },

  country: {
    path: "/api/country",
    parameter: "name",
    label: "Country Information",
    validate: validateText
  },

  ifsc: {
    path: "/api/ifsc",
    parameter: "ifsc",
    label: "IFSC Bank Lookup",
    validate: validateIfsc
  },

  pincode: {
    path: "/api/pincode",
    parameter: "pincode",
    label: "Indian Postal Lookup",
    validate: validatePincode
  },

  gstInfo: {
    path: "/api/gst-info",
    parameter: "gst",
    label: "GST Information",
    validate: validateGstin
  },

  gstSearch: {
    path: "/api/gst-search",
    parameter: "gstin",
    label: "GST Search",
    validate: validateGstin
  },

  gstDirect: {
    path: "/api/gst-direct",
    parameter: "gstin",
    label: "Direct GST Lookup",
    validate: validateGstin
  },

  twitterProfile: {
    path: "/api/twitter-profile-v2",
    parameter: "username",
    label: "Public X Profile",
    validate: validateUsername
  },

  bgmi: {
    path: "/api/bgmi",
    parameter: "user",
    label: "BGMI Public Player Lookup",
    validate: validateText
  },

  ai: {
    path: "/api/ai-gf",
    parameter: "prompt",
    label: "AI Assistant",
    validate: validatePrompt
  }
});

function validateText(value) {
  return typeof value === "string" &&
    value.trim().length >= 1 &&
    value.trim().length <= 300;
}

function validatePrompt(value) {
  return typeof value === "string" &&
    value.trim().length >= 1 &&
    value.trim().length <= 2000;
}

function validateIp(value) {
  if (typeof value !== "string") return false;

  const input = value.trim();

  const ipv4 =
    /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

  const ipv6 =
    /^[0-9a-fA-F:]{2,45}$/;

  return ipv4.test(input) || ipv6.test(input);
}

function validateIfsc(value) {
  return typeof value === "string" &&
    /^[A-Z]{4}0[A-Z0-9]{6}$/.test(
      value.trim().toUpperCase()
    );
}

function validatePincode(value) {
  return typeof value === "string" &&
    /^[1-9][0-9]{5}$/.test(value.trim());
}

function validateGstin(value) {
  return typeof value === "string" &&
    /^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/.test(
      value.trim().toUpperCase()
    );
}

function validateUsername(value) {
  return typeof value === "string" &&
    /^[a-zA-Z0-9_]{1,15}$/.test(value.trim());
}

function buildUrl(route, value) {
  const url = new URL(route.path, BASE_URL);

  url.searchParams.set(
    route.parameter,
    value.trim()
  );

  return url.toString();
}

async function request(route, value) {
  if (!route.validate(value)) {
    throw new Error(
      `Invalid input for ${route.label}.`
    );
  }

  const controller = new AbortController();

  const timeout = setTimeout(
    () => controller.abort(),
    TIMEOUT_MS
  );

  try {
    const response = await fetch(
      buildUrl(route, value),
      {
        method: "GET",
        headers: {
          Accept: "application/json, text/plain"
        },
        signal: controller.signal,
        redirect: "error",
        cache: "no-store"
      }
    );

    const body = await response.text();

    if (body.length > MAX_RESPONSE_SIZE) {
      throw new Error(
        "Provider response exceeded the allowed size."
      );
    }

    if (!response.ok) {
      throw new Error(
        `Provider returned HTTP ${response.status}.`
      );
    }

    let data;

    try {
      data = JSON.parse(body);
    } catch {
      data = {
        response_text: body
      };
    }

    return {
      provider: "ASURX",
      service: route.label,
      success: true,
      retrieved_at: new Date().toISOString(),
      http_status: response.status,
      data
    };
  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error(
        `${route.label} timed out.`
      );
    }

    throw new Error(
      `${route.label}: ${error.message || "Request failed."}`
    );
  } finally {
    clearTimeout(timeout);
  }
}

export const AsurxAPI = Object.freeze({
  availableServices() {
    return Object.entries(ROUTES).map(
      ([id, route]) => ({
        id,
        name: route.label
      })
    );
  },

  async run(service, value) {
    const route = ROUTES[service];

    if (!route) {
      throw new Error(
        "Unknown or unavailable ASURX service."
      );
    }

    return request(route, String(value ?? ""));
  },

  async testConnection() {
    try {
      const result = await this.run(
        "country",
        "Nigeria"
      );

      return {
        online: true,
        message: "ASURX provider responded.",
        result
      };
    } catch (error) {
      return {
        online: false,
        message: error.message
      };
    }
  }
});

export default AsurxAPI;
