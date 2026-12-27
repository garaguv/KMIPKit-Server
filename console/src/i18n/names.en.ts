import type { Names } from "./names";

/**
 * In English, what the server does not say, or says for a program. The rest is not here: the text of the
 * server is that of the settings and of the metrics.
 */
export const en = {
  backend: {
    degraded: "Degraded",
    down: "Down",
    ok: "Working",
    settling: "Back, settling what was left half done",
  },
  error: {
    adoption_refused: "The keys cannot be taken like that.",
    bad_cursor: "This page of the list is no longer there: go back to the first.",
    bad_request: "The server does not understand what it was asked.",
    busy: "The server is doing this already, or something that excludes it. Try again later.",
    catalogue_unavailable: "The catalogue of the server does not answer.",
    changes_off: "The configuration of the server lets the console change nothing.",
    configuration_changed: "The configuration file is not the one that was read: read it again.",
    configuration_invalid: "The configuration is not valid.",
    file_not_editable: "This change has to be made in the configuration file, by hand.",
    file_not_writable: "The server may not write its configuration file.",
    internal: "The server failed, and its log says why.",
    kmip_off:
      "The configuration of the server does not let the console ask for operations of KMIP.",
    method_not_allowed: "The server does not do this here.",
    not_allowed: "This client may look, and not do this.",
    not_compared: "No comparison has ended since the catalogue was restored.",
    not_found: "The server does not have it.",
    not_from_the_console: "The server did not take this as a request of the console.",
    not_json: "The server does not understand what it was sent.",
    not_restored: "The catalogue does not come from a copy, or was accepted already.",
    not_signed_in: "Nobody is signed in.",
    timeout: "The server did not answer in time.",
    too_large: "It is too large for the server.",
    too_many_attempts: "Too many attempts.",
    unexpected_answer: "What answered is not the server, or something is between them.",
    unreachable: "The server does not answer.",
    wrong_user_or_password: "The user or the password is wrong.",
  },
  metric: {},
  node: {
    degraded: "Serving, and something is wrong",
    not_serving: "Not serving",
    serving: "Serving",
  },
  outcome: {
    failed: "Failed",
    intention: "About to be tried",
    success: "Done",
    unknown: "Nobody knows",
  },
  run: {
    done: "Done",
    failed: "Failed",
    never: "Never asked for",
    running: "Under way",
    stopped: "Stopped",
  },
  setting: {},
  state: {
    Active: "Active",
    Compromised: "Compromised",
    Deactivated: "Deactivated",
    Destroyed: "Destroyed",
    DestroyedCompromised: "Destroyed and compromised",
    PreActive: "Not active yet",
  },
  verification: {
    broken: "Broken",
    fits: "It fits",
    never: "Never checked",
    running: "Being checked",
    unread: "Not read to the end",
  },
} satisfies Names;
