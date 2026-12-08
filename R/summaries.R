# ----------------------------------------------------------------------------
# verdifax, the board summary, the response-time report and the rule in force
# (round 64)
# ----------------------------------------------------------------------------
#
# The server seals a period summary, verdifax.period-summary.v1: figures
# counted from the account's signal feed alone, up to a feed head on the
# public log, each with the digest of the exact events it counts. The
# response-time report, verdifax.response-times.v1, is computed from the
# same feed. This SDK fetches them and returns them as the server sent
# them; it never recounts them. verdifax-verify recounts them from the feed.

.SUMMARIES_PATH <- "/account/summaries"
.RESPONSE_TIMES_PATH <- "/account/signoffs/response-times"
.PERIOD_SUMMARY_FORMAT <- "verdifax.period-summary.v1"
.RESPONSE_TIMES_FORM <- "verdifax.response-times.v1"
.MAX_TARGET_SECONDS <- 366 * 24 * 3600
.PDF_MAGIC <- charToRaw("%PDF-")

.period_text <- function(value, name) {
  if (!is.character(value) || length(value) != 1 || is.na(value) || !nzchar(value)) {
    .invalid(name, " must be a time, a single non-empty string such as \"2026-11-01T00:00:00Z\"", call. = FALSE)
  }
  as.vector(value)
}

.is_hex64 <- function(value) {
  is.character(value) && length(value) == 1 && !is.na(value) && grepl("^[0-9a-f]{64}$", value)
}

.whole <- function(value) {
  is.numeric(value) && length(value) == 1 && !is.na(value) && is.finite(value) && value == floor(value)
}

# A sealed period summary's form, checked before it is returned.
.check_summary <- function(summary, where) {
  if (!is.list(summary) || !identical(summary[["format"]], .PERIOD_SUMMARY_FORMAT) ||
      !.is_hex64(summary[["summary_hash"]])) {
    stop("the server's ", where, " is not a sealed ", .PERIOD_SUMMARY_FORMAT, " with a summary_hash",
         call. = FALSE)
  }
  invisible(summary)
}

# A summary's feed-head statement, checked before it is returned; with the
# summary, it must be the head the summary names.
.check_summary_head <- function(head, where, summary = NULL) {
  if (!is.list(head) || !identical(head[["format"]], "verdifax.feed-head.v1") ||
      !is.character(head[["account"]]) || length(head[["account"]]) != 1 ||
      !grepl("^account-[1-9][0-9]*\\z", head[["account"]], perl = TRUE) ||
      !.whole(head[["sequence"]]) || head[["sequence"]] <= 0 ||
      !.is_hex64(head[["head_hash"]]) || !.is_hex64(head[["head_statement_hash"]]) ||
      !is.character(head[["stated_at"]]) || length(head[["stated_at"]]) != 1 || !nzchar(head[["stated_at"]])) {
    stop("the server's ", where, " is not a verdifax.feed-head.v1 statement", call. = FALSE)
  }
  if (!is.null(summary) &&
      (!identical(head[["head_statement_hash"]], summary[["head_statement_hash"]]) ||
       !isTRUE(head[["sequence"]] == summary[["head_sequence"]]) ||
       !identical(head[["head_hash"]], summary[["head_hash"]]))) {
    stop("the server's ", where, " is not the one its summary names", call. = FALSE)
  }
  invisible(head)
}

#' Seal a summary of a period of the account's feed, for a board.
#'
#' Calls `POST /account/summaries` with the account's owner key and the body
#' `{"from": from, "to": to}`. The server counts the account's signal feed
#' alone, up to a feed head it puts on the public log, and seals the figures
#' as `verdifax.period-summary.v1`, anchored on the public log. It answers
#' HTTP 201 for a new summary, and 200 with `reused` `TRUE` for the summary
#' already sealed for that period over the same feed. The figures are
#' counts of what the feed holds: for example sign-offs counted as "a
#' registered approver key signed approve", never as a person's judgment.
#' Verdifax states no verdict on them, and this SDK never recounts them;
#' `verdifax-verify` recounts them from the feed. The server refuses a period
#' that ended less than 15 minutes ago (422), and answers 409 while its
#' round 64 release setting is off.
#'
#' @inheritParams verdifax_get_account
#' @param from,to RFC 3339 times, such as `"2026-11-01T00:00:00Z"`; `to`
#'   after `from`. The server reads them; the client checks only that each
#'   is a non-empty string.
#'
#' @return Parsed API response list: `id`, `reused`, `head` and `summary`, the
#'   sealed statement (`format`, `account`, `from`, `to`, `counting_rules`,
#'   `head_sequence`, `head_hash`, `head_statement_hash`, `figures`, each a
#'   `name`, `value` and `events_digest`, `stated_at`, `summary_hash` and
#'   `anchor`). `head` is the feed-head statement the summary counted up to,
#'   as put on the public log. To save each exactly as sealed, read them
#'   with [verdifax_get_summary()] and [verdifax_get_summary_head()]. The call stops with an error when the answer
#'   is not a sealed summary with a positive `id`.
#'
#' @export
verdifax_create_summary <- function(client, from, to) {
  body <- list(from = .period_text(from, "from"), to = .period_text(to, "to"))
  answer <- .send(client, "POST", .SUMMARIES_PATH, body)
  if (!is.list(answer) || !.whole(answer[["id"]]) || answer[["id"]] <= 0 ||
      !is.logical(answer[["reused"]]) || length(answer[["reused"]]) != 1 || is.na(answer[["reused"]])) {
    stop("the server's answer has no summary id and reused flag", call. = FALSE)
  }
  .check_summary(answer[["summary"]], "summary")
  if (!is.null(answer[["head"]])) {
    .check_summary_head(answer[["head"]], "summary head", answer[["summary"]])
  }
  answer
}

#' List the account's period summaries.
#'
#' Calls `GET /account/summaries` with the account's owner key, newest
#' first.
#'
#' @inheritParams verdifax_get_account
#' @param limit Optional positive whole number; the server lists at most 200.
#'
#' @return Parsed API response list: `summaries`, each with `id`, `from`,
#'   `to`, `head_sequence`, `stated_at`, `summary_hash`, `on_public_log` and,
#'   when on the public log, `log_entry_id`, and `limit`.
#'
#' @export
verdifax_list_summaries <- function(client, limit = NULL) {
  if (!is.null(limit)) {
    .require_id(limit, "limit")
  }
  answer <- .perform(.get(client, .SUMMARIES_PATH, .query(limit = limit)))
  if (!is.list(answer) || !is.list(answer[["summaries"]])) {
    stop("the server's answer has no summaries list", call. = FALSE)
  }
  answer
}

#' One period summary, as the exact JSON text the server sealed.
#'
#' Calls `GET /account/summaries/{id}` with the account's owner key. Save it
#' with `writeLines()` and check it with `verdifax-verify`, which recounts
#' the figures from the account's feed. It is returned as text, as
#' [verdifax_get_policy_history()] is, so nothing is changed by reading it;
#' read its fields with `jsonlite::fromJSON(text, simplifyVector = FALSE)`.
#'
#' @inheritParams verdifax_get_account
#' @param id The summary's id, a positive whole number, as
#'   [verdifax_create_summary()] or [verdifax_list_summaries()] gives it.
#'
#' @return The JSON text as a single string. The call stops with an error
#'   when it is not a sealed `verdifax.period-summary.v1`.
#'
#' @export
verdifax_get_summary <- function(client, id) {
  text <- .get_body_text(client, paste0(.SUMMARIES_PATH, "/", .require_id(id, "id")))
  parsed <- tryCatch(jsonlite::fromJSON(text, simplifyVector = FALSE), error = function(e) NULL)
  .check_summary(parsed, "summary")
  text
}

#' The feed-head statement a summary counted up to, as exact JSON text.
#'
#' Calls `GET /account/summaries/{id}/head` with the account's owner key. The
#' server serves the head exactly as Verdifax put it on the public log, also
#' after later events reach the feed. Save it with `writeLines()` beside the
#' summary and give it to `verdifax-verify --summary-head` when the feed page
#' you check does not end with it.
#'
#' @inheritParams verdifax_get_summary
#'
#' @return The JSON text as a single string. The call stops with an error
#'   when it is not a `verdifax.feed-head.v1` statement.
#'
#' @export
verdifax_get_summary_head <- function(client, id) {
  text <- .get_body_text(client, paste0(.SUMMARIES_PATH, "/", .require_id(id, "id"), "/head"))
  parsed <- tryCatch(jsonlite::fromJSON(text, simplifyVector = FALSE), error = function(e) NULL)
  .check_summary_head(parsed, "summary head")
  text
}

#' One period summary as a PDF for a board.
#'
#' Calls `GET /account/summaries/{id}/report.pdf` with the account's owner
#' key. The report prints the sealed figures as stated; `verdifax-verify`
#' recounts them.
#'
#' @inheritParams verdifax_get_summary
#'
#' @return A raw vector of the PDF bytes. Save it with `writeBin()`. The
#'   call stops with an error when the bytes are not a PDF.
#'
#' @export
verdifax_download_summary_report <- function(client, id) {
  path <- paste0(.SUMMARIES_PATH, "/", .require_id(id, "id"), "/report.pdf")
  bytes <- .resp_raw(httr2::req_perform(.get(client, path)))
  if (length(bytes) < length(.PDF_MAGIC) || !identical(bytes[seq_along(.PDF_MAGIC)], .PDF_MAGIC)) {
    stop("the server's report is not a PDF", call. = FALSE)
  }
  bytes
}

#' The response-time report: how long each result waited for its sign-offs.
#'
#' Calls `GET /account/signoffs/response-times` with the account's owner
#' key. The server computes `verdifax.response-times.v1` from the account's
#' feed alone, up to a feed head on the public log: for each result of the
#' period, the wait to its first sign-off, its first approval and the
#' decision in force, with public-log times first and the sealed record
#' times beside, and the customer's own target where one is sealed or
#' asked for. Each result's `standing` states the measurement against the
#' target; Verdifax judges none of it. This SDK never recounts the report;
#' `verdifax-verify` recounts it from the feed.
#'
#' @inheritParams verdifax_get_account
#' @param from,to RFC 3339 times; results sealed at or after `from` and
#'   before `to`.
#' @param target Optional whole number of seconds, 1 to 31622400, compared
#'   for each result that seals no target of its own.
#' @param pack `TRUE` to include, in `feed`, the feed the report was
#'   computed from, so `verdifax-verify` can recount it offline.
#'
#' @return The report as the exact JSON text the server sent, a single
#'   string, so a packed report is saved for `verdifax-verify` unchanged:
#'   `form`, `account`, `from`, `to`, `counting_rules`, `request_target`,
#'   `head_sequence`, `head`, `results`, `aggregates` and, with `pack`,
#'   `feed`. Read it with `jsonlite::fromJSON(text, simplifyVector = FALSE)`.
#'   The call stops with an error when it is not a `verdifax.response-times.v1`
#'   report.
#'
#' @export
verdifax_get_response_times <- function(client, from, to, target = NULL, pack = FALSE) {
  from <- .period_text(from, "from")
  to <- .period_text(to, "to")
  if (!is.null(target) && (!.whole(target) || target < 1 || target > .MAX_TARGET_SECONDS)) {
    .invalid("target must be a whole number of seconds from 1 to ", format(.MAX_TARGET_SECONDS, scientific = FALSE),
         call. = FALSE)
  }
  if (!is.logical(pack) || length(pack) != 1 || is.na(pack)) {
    .invalid("pack must be TRUE or FALSE", call. = FALSE)
  }
  query <- .query(from = from, to = to, target = target, pack = if (pack) "1" else NULL)
  text <- .resp_json_text(httr2::req_perform(.get(client, .RESPONSE_TIMES_PATH, query)))
  parsed <- tryCatch(jsonlite::fromJSON(text, simplifyVector = FALSE), error = function(e) NULL)
  if (!is.list(parsed) || !identical(parsed[["form"]], .RESPONSE_TIMES_FORM)) {
    stop("the server's answer is not a ", .RESPONSE_TIMES_FORM, " report", call. = FALSE)
  }
  text
}


# ── The rule in force ───────────────────────────────────────────────────────

.ACTIVATION_FORM <- "verdifax.policy.activation.v1"
.RFC3339 <- paste0("^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})",
                   "(\\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})\\z")

# An RFC 3339 time as c(whole seconds since 1970, nanoseconds), or NULL.
# The seconds stay well inside a double's exact range; the nanoseconds are
# kept apart, so no instant is rounded.
.instant <- function(text) {
  if (!is.character(text) || length(text) != 1 || is.na(text) || !grepl(.RFC3339, text, perl = TRUE)) {
    return(NULL)
  }
  part <- function(i) regmatches(text, regexec(.RFC3339, text, perl = TRUE))[[1]][i + 1]
  year <- as.numeric(part(1)); month <- as.numeric(part(2)); day <- as.numeric(part(3))
  hour <- as.numeric(part(4)); minute <- as.numeric(part(5)); second <- as.numeric(part(6))
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60) {
    return(NULL)
  }
  y <- year - (if (month <= 2) 1 else 0)
  era <- y %/% 400
  yoe <- y - era * 400
  doy <- (153 * (month + (if (month > 2) -3 else 9)) + 2) %/% 5 + day - 1
  doe <- yoe * 365 + yoe %/% 4 - yoe %/% 100 + doy
  days <- era * 146097 + doe - 719468
  seconds <- days * 86400 + hour * 3600 + minute * 60 + second
  zone <- part(8)
  if (zone != "Z") {
    offset <- as.numeric(substr(zone, 2, 3)) * 3600 + as.numeric(substr(zone, 5, 6)) * 60
    seconds <- if (substr(zone, 1, 1) == "+") seconds - offset else seconds + offset
  }
  fraction <- sub("^\\.", "", part(7))
  nanos <- as.numeric(paste0(fraction, strrep("0", 9 - nchar(fraction))))
  c(seconds, nanos)
}

# Whether instant a is at or before instant b.
.not_after <- function(a, b) a[1] < b[1] || (a[1] == b[1] && a[2] <= b[2])

.text_of <- function(value) if (is.character(value) && length(value) == 1 && !is.na(value)) value else ""

.decision <- function(policy, binding, found_by) {
  list(policy = policy, activation_hash = .text_of(binding[["activation_hash"]]),
       policy_hash = .text_of(binding[["policy_hash"]]), fired_rule_id = .text_of(binding[["fired_rule_id"]]),
       outcome = .text_of(binding[["outcome"]]), found_by = found_by,
       sequence = NULL, chain_id = NULL, activated_at = NULL)
}

.policy_of_chain <- function(chain) {
  chain <- .text_of(chain)
  if (startsWith(chain, "account-")) "account" else if (startsWith(chain, "api-key-")) "key" else ""
}

.json_value <- function(value, name) {
  if (is.character(value) && length(value) == 1 && !is.na(value)) {
    value <- tryCatch(jsonlite::fromJSON(value, simplifyVector = FALSE),
                      error = function(e) .invalid(name, " is not JSON", call. = FALSE))
  }
  value
}

.history_changes <- function(policy_history) {
  if (is.null(policy_history)) {
    return(list())
  }
  history <- .json_value(policy_history, "policy_history")
  if (!is.list(history) || !is.null(names(history))) {
    .invalid("policy_history must be a list of changes, as verdifax_get_policy_history() returns it", call. = FALSE)
  }
  Filter(function(item) is.list(item) && identical(item[["format"]], .ACTIVATION_FORM), history)
}

.change_in_force <- function(changes, clock_text) {
  clock <- .instant(clock_text)
  if (is.null(clock)) {
    stop("the refusal's gap_clock ", .text_of(clock_text), " is not an RFC 3339 time", call. = FALSE)
  }
  in_force <- NULL
  for (change in changes) {
    at <- .instant(change[["activated_at"]])
    if (!is.null(at) && .not_after(at, clock)) {
      in_force <- change
    }
  }
  if (is.null(in_force)) {
    stop("no change in this history was in force at the refusal's clock, ", .text_of(clock_text), call. = FALSE)
  }
  in_force
}

.gap_decision <- function(gap, context, changes, given) {
  policy_hash <- .text_of(gap[["policy_hash"]])
  sealed <- .text_of(gap[["activation_hash"]])
  matched <- list()
  for (policy in c("account", "key")) {
    b <- context[[if (policy == "account") "account_policy" else "policy"]]
    if (is.list(b) && identical(b[["policy_hash"]], policy_hash) && nzchar(.text_of(b[["activation_hash"]]))) {
      matched[[length(matched) + 1]] <- list(policy = policy, binding = b)
    }
  }
  base <- list(policy_hash = policy_hash, fired_rule_id = "", outcome = "attestation_gap")
  if (nzchar(sealed)) {
    names_sealed <- vapply(matched, function(m) identical(m$binding[["activation_hash"]], sealed), logical(1))
    if (length(matched) > 0 && !any(names_sealed)) {
      stop("the attestation-gap receipt seals another policy change than its receipt context names for the same policy",
           call. = FALSE)
    }
    policy <- if (any(names_sealed)) matched[[which(names_sealed)[1]]]$policy else ""
    decision <- .decision(policy, c(base, list(activation_hash = sealed)), "receipt")
  } else if (length(matched) > 0) {
    decision <- .decision(matched[[1]]$policy, c(base, list(activation_hash = matched[[1]]$binding[["activation_hash"]])),
                          "receipt_context")
  } else {
    if (!given) {
      stop("this refusal for missing fields names no policy change; pass policy_history, the history of the ",
           "policy it names, to find the change in force at its clock", call. = FALSE)
    }
    change <- .change_in_force(changes, gap[["gap_clock"]])
    if (!identical(change[["policy_hash"]], policy_hash)) {
      stop("change ", format(change[["sequence"]]), ", in force at the refusal's clock, put another policy in force ",
           "than the refusal names", call. = FALSE)
    }
    decision <- .decision(.policy_of_chain(change[["chain_id"]]),
                          c(base, list(activation_hash = .text_of(change[["activation_hash"]]))), "policy_history")
  }
  held <- vapply(changes, function(c) identical(c[["activation_hash"]], decision$activation_hash), logical(1))
  if (nzchar(decision$activation_hash) && any(held)) {
    change <- .change_in_force(changes, gap[["gap_clock"]])
    if (!identical(change[["activation_hash"]], decision$activation_hash)) {
      stop("the refusal was made under another change than change ", format(change[["sequence"]]),
           ", the one in force at its clock", call. = FALSE)
    }
  }
  decision
}

#' The policy change each decision in a record or receipt was made under.
#'
#' Every decision Verdifax seals names the change (`activation_hash`) of the
#' policy in force, so it can be matched to that change in the policy
#' history. `document` is a record bundle, as [verdifax_get_run_artifacts()]
#' returns it, whose `epa` section seals the account's `account_policy_gate`
#' and the key's `policy_gate`; or a receipt answer, such as
#' [verdifax_get_deny_receipt()] returns, whose `receipt_context` seals each
#' decision. A refusal for missing fields (`attestation_gap_receipt`) gives
#' one decision: the change it seals, or the one its receipt context names
#' for the same policy, or, for a receipt that names none, the change in
#' force at its `gap_clock` in `policy_history`, which is then required.
#' Times are compared to the nanosecond, as the instants they name.
#'
#' `policy_history` is otherwise optional: what [verdifax_get_policy_history()]
#' or [verdifax_get_account_policy_history()] returns. When it holds a
#' decision's change, the answer adds the change's `sequence`, `chain_id` and
#' `activated_at`. A decision under the built-in policy names no change and
#' is left out. This makes no request. `verdifax-verify` stays the check of
#' the history and the records; this only reads them. The shared vector
#' `sdk-rule-in-force-vector.json` holds the four SDKs to the same answers.
#'
#' @param document A record bundle or receipt answer, as JSON text or a list
#'   parsed with `jsonlite::fromJSON(text, simplifyVector = FALSE)`.
#' @param policy_history `NULL`, or the policy history as JSON text or such
#'   a list.
#'
#' @return A list of decisions, the account's first, each a named list:
#'   `policy` (`"account"`, `"key"`, or `""` when nothing says which),
#'   `activation_hash`, `policy_hash`, `fired_rule_id`, `outcome`,
#'   `found_by` (`"record"`, `"receipt_context"`, `"receipt"` or
#'   `"policy_history"`), and `sequence`, `chain_id` and `activated_at`
#'   from the history, `NULL` when it does not hold the change.
#'
#' @export
verdifax_rule_in_force <- function(document, policy_history = NULL) {
  document <- .json_value(document, "document")
  if (!is.list(document) || is.null(names(document))) {
    .invalid("document must be a record bundle or a receipt answer", call. = FALSE)
  }
  given <- !is.null(policy_history)
  changes <- .history_changes(policy_history)
  out <- list()
  if (is.list(document[["epa"]]) && !is.null(names(document[["epa"]]))) {
    epa <- document[["epa"]]
    for (policy in c("account", "key")) {
      g <- epa[[if (policy == "account") "account_policy_gate" else "policy_gate"]]
      if (is.list(g) && nzchar(.text_of(g[["activation_hash"]]))) {
        out[[length(out) + 1]] <- .decision(policy, g, "record")
      }
    }
  } else if (is.list(document[["receipt_context"]]) && !is.null(names(document[["receipt_context"]]))) {
    context <- document[["receipt_context"]]
    gap <- document[["attestation_gap_receipt"]]
    if (is.list(gap) && !is.null(names(gap))) {
      out[[1]] <- .gap_decision(gap, context, changes, given)
    } else {
      for (policy in c("account", "key")) {
        b <- context[[if (policy == "account") "account_policy" else "policy"]]
        if (is.list(b) && nzchar(.text_of(b[["activation_hash"]]))) {
          out[[length(out) + 1]] <- .decision(policy, b, "receipt_context")
        }
      }
    }
  } else {
    .invalid("document must be a record bundle (with an epa section) or a receipt answer (with a receipt_context)",
         call. = FALSE)
  }
  for (i in seq_along(out)) {
    for (change in changes) {
      if (identical(change[["activation_hash"]], out[[i]]$activation_hash)) {
        sequence <- change[["sequence"]]
        out[[i]]["sequence"] <- list(if (.whole(sequence)) sequence else NULL)
        chain <- .text_of(change[["chain_id"]])
        out[[i]]["chain_id"] <- list(if (nzchar(chain)) chain else NULL)
        at <- .text_of(change[["activated_at"]])
        out[[i]]["activated_at"] <- list(if (nzchar(at)) at else NULL)
        if (!nzchar(out[[i]]$policy)) {
          out[[i]]$policy <- .policy_of_chain(change[["chain_id"]])
        }
      }
    }
  }
  out
}
