# ----------------------------------------------------------------------------
# verdifax, the account stop (round 64)
# ----------------------------------------------------------------------------
#
# The account's owner and Verdifax each hold a stop of their own on the
# account, and each lifts only its own. The account runs only while neither
# stands. While a stop stands, every new run is refused with a sealed deny
# receipt (fired_rule_id account_stop, code ACCOUNT_STOPPED); runs already in
# progress finish and the stop record counts them. A stop touches no key.
# Each stop and each lift is sealed in the account's signal feed as
# account.stopped or account.resumed, a verdifax.account-stop.v1 record.
# verdifax-verify reads those records since v0.38.0; use its latest release.

.ACCOUNT_STOP_PATH <- "/account/stop"
.ACCOUNT_RESUME_PATH <- "/account/resume"
.STOP_CHANGES <- c(stop = "account.stopped", resume = "account.resumed")
.STOP_SIGNOFFS <- c("accept", "refuse")
.STOP_WEBHOOKS <- c("continue", "pause")
.STOP_REASON_MAX_BYTES <- 1000L
.STOP_UNSIGNED_NEEDS_KEY <- paste0(
  "a signed stop needs a client with signing_key, the owner key's request key; ",
  "pass unsigned = TRUE for a stop the record seals as the server's word, ",
  "as a member key granted account_stop must, so nothing was sent"
)
.RESUME_NEEDS_KEY <- paste0(
  "lifting the owner's stop must be signed by the owner key's request key: ",
  "construct the client with signing_key, so nothing was sent"
)

.stop_choice <- function(value, name, choices) {
  if (!is.character(value) || length(value) != 1 || is.na(value) || !value %in% choices) {
    .invalid(name, " must be ", paste0("\"", choices, "\"", collapse = " or "), call. = FALSE)
  }
  as.vector(value)
}

# The reason as sent: NULL or "" is none. Only its SHA-256 is sealed.
.stop_reason <- function(reason) {
  if (is.null(reason)) {
    return("")
  }
  if (!is.character(reason) || length(reason) != 1 || is.na(reason) || !validUTF8(enc2utf8(reason)) ||
      length(.utf8_bytes(reason)) > .STOP_REASON_MAX_BYTES) {
    .invalid("reason must be a single string of at most ", .STOP_REASON_MAX_BYTES, " bytes of UTF-8", call. = FALSE)
  }
  enc2utf8(as.vector(reason))
}

.stop_reason_hash <- function(reason) {
  if (nzchar(reason)) .sha256_hex(reason) else ""
}

#' The subject the owner's request key signs for a stop or a resume.
#'
#' Joins, with single spaces, the action, `key=` and the owner key's id, for
#' a stop `signoffs=` and `webhooks=` (defaults `"accept"` and
#' `"continue"`), for a resume `lifts=` and the feed place of the stop it
#' lifts, and `reason_sha256=` with the lowercase hex SHA-256 of the
#' reason's UTF-8 bytes, or nothing. The owner signs it over
#' `verdifax_owner_change_preimage()` with the change `account.stopped` or
#' `account.resumed`. The shared vector `sdk-account-stop-vector.json` holds
#' the four SDKs and the server to the same subject. This makes no request.
#'
#' @param action `"stop"` or `"resume"`.
#' @param key_id The owner key's id, a positive whole number.
#' @param signoffs For a stop, `"accept"` (the default) or `"refuse"`. A
#'   resume names none.
#' @param webhooks For a stop, `"continue"` (the default) or `"pause"`. A
#'   resume names none.
#' @param lifts_sequence For a resume, the feed place of the stop it lifts,
#'   a positive whole number. A stop names none.
#' @param reason Optional reason, at most 1000 bytes of UTF-8.
#'
#' @return A single string.
#'
#' @export
verdifax_account_stop_subject <- function(action, key_id, signoffs = NULL, webhooks = NULL,
                                          lifts_sequence = NULL, reason = NULL) {
  action <- .stop_choice(action, "action", names(.STOP_CHANGES))
  parts <- c(action, paste0("key=", .require_id(key_id, "key_id")))
  if (action == "stop") {
    if (!is.null(lifts_sequence)) {
      .invalid("a stop names no lifts_sequence; a resume lifts a stop", call. = FALSE)
    }
    parts <- c(parts,
               paste0("signoffs=", .stop_choice(signoffs %||% "accept", "signoffs", .STOP_SIGNOFFS)),
               paste0("webhooks=", .stop_choice(webhooks %||% "continue", "webhooks", .STOP_WEBHOOKS)))
  } else {
    if (!is.null(signoffs) || !is.null(webhooks)) {
      .invalid("a resume names no scope (signoffs, webhooks)", call. = FALSE)
    }
    if (is.null(lifts_sequence)) {
      .invalid("a resume names lifts_sequence, the feed place of the stop it lifts", call. = FALSE)
    }
    parts <- c(parts, paste0("lifts=", .require_id(lifts_sequence, "lifts_sequence")))
  }
  paste(c(parts, paste0("reason_sha256=", .stop_reason_hash(.stop_reason(reason)))), collapse = " ")
}

# The owner key's id: the one given, or the one owner key GET /account/keys
# lists that is not revoked.
.owner_key_id <- function(client, key_id) {
  if (!is.null(key_id)) {
    .require_id(key_id, "key_id")
    return(as.vector(key_id))
  }
  keys <- verdifax_list_account_keys(client)[["keys"]]
  owners <- Filter(function(k) is.list(k) && isTRUE(k[["owner"]]) && !isTRUE(k[["revoked"]]), keys)
  if (length(owners) != 1 || !.is_whole(owners[[1]][["id"]]) || owners[[1]][["id"]] < 1) {
    stop(
      "GET /account/keys does not list exactly one active owner key, so the stop was not signed; ",
      "pass key_id, the owner key's id",
      call. = FALSE
    )
  }
  as.vector(owners[[1]][["id"]])
}

.same_number <- function(got, want) {
  is.numeric(got) && length(got) == 1 && !is.na(got) && got == want
}

# The stop record the server returns must carry what was sent, or the call
# stops. `expected` holds action, decided_by, key_id (or NULL), lifts (or
# NULL), the reason's hash, and how it was signed: "owner" (body's
# owner_signature under signer), "unsigned" or "admin".
.check_returned_stop <- function(result, expected, body) {
  record <- result[["account_stop"]]
  same <- is.list(record) &&
    identical(record[["action"]], expected$action) &&
    identical(record[["decided_by"]], expected$decided_by) &&
    identical(record[["reason_sha256"]] %||% "", expected$reason_hash)
  if (same && expected$action == "stop") {
    scope <- record[["scope"]]
    same <- is.list(scope) && identical(scope[["signoffs"]], body$signoffs) &&
      identical(scope[["webhooks"]], body$webhooks)
  } else if (same) {
    same <- is.null(record[["scope"]])
  }
  if (same && !is.null(expected$key_id)) {
    same <- .same_number(record[["key_id"]], expected$key_id)
  }
  if (same && !is.null(expected$lifts)) {
    same <- .same_number(record[["lifts_sequence"]], expected$lifts)
  }
  if (same) {
    same <- switch(expected$signed,
      owner = .same_owner_signature(record[["owner_signature"]], body$owner_signature, expected$signer),
      unsigned = is.null(record[["owner_signature"]]) && is.character(record[["unsigned"]]) &&
        length(record[["unsigned"]]) == 1 && nzchar(record[["unsigned"]]),
      admin = is.null(record[["owner_signature"]])
    )
  }
  if (!isTRUE(same)) {
    stop(
      "the server returned an account stop record that does not carry the action, decided_by, ",
      "scope or lifts_sequence, reason_sha256, key and signature that were sent",
      call. = FALSE
    )
  }
  result
}

#' Stop the account: place the owner's stop.
#'
#' Calls `POST /account/stop` with the account's owner key, or with a member
#' key its owner granted `"account_stop"` in its tool allowlist. While any
#' stop stands, every new run is refused with a sealed deny receipt
#' (`fired_rule_id` `account_stop`, code `ACCOUNT_STOPPED`) and HTTP 422;
#' runs already in progress finish and the stop record counts them. No key
#' is revoked or changed. The stop is sealed in the account's signal feed as
#' an `account.stopped` event.
#'
#' By default the client's `signing_key`, the owner key's request key, signs
#' the stop over `verdifax_account_stop_subject()`, and the record seals the
#' signature. With `unsigned = TRUE` nothing is signed and the record seals
#' the server's statement that the account's key asked for the stop; a
#' member key always stops this way. Only the owner's signed resume lifts
#' it (`verdifax_resume_account()`). Needs a server whose round 64 release
#' setting is on (HTTP 409 otherwise).
#'
#' @inheritParams verdifax_get_account
#' @param signoffs `"accept"` (the default) to accept sign-offs on results
#'   already sealed while the stop stands, or `"refuse"` to refuse them.
#' @param webhooks `"continue"` (the default) to keep delivering webhooks,
#'   or `"pause"` to hold them until the stop is lifted.
#' @param reason Optional reason, at most 1000 bytes of UTF-8. Only its
#'   SHA-256 is sealed.
#' @param unsigned `TRUE` to send the stop with no signature.
#' @param key_id For a signed stop, the owner key's id. When `NULL`, it is
#'   read from `verdifax_list_account_keys()`, which must list exactly one
#'   active owner key.
#' @param account_id For a signed stop, the account label the signature
#'   covers, for example `"account-7"`. When `NULL`, it is read from
#'   `verdifax_get_account()`.
#'
#' @return Parsed API response list with `ok`, `account_id`, `stopped`,
#'   `holds` (each stop standing: `holder`, `stop_sequence`, `stopped_at`,
#'   `scope`) and `account_stop`, the sealed record. The call stops with an
#'   error when the record does not carry the action, `decided_by` owner,
#'   scope, reason hash and signature (or the unsigned statement) sent.
#'
#' @export
verdifax_stop_account <- function(client, signoffs = "accept", webhooks = "continue", reason = NULL,
                                  unsigned = FALSE, key_id = NULL, account_id = NULL) {
  signoffs <- .stop_choice(signoffs, "signoffs", .STOP_SIGNOFFS)
  webhooks <- .stop_choice(webhooks, "webhooks", .STOP_WEBHOOKS)
  reason <- .stop_reason(reason)
  if (!is.logical(unsigned) || length(unsigned) != 1 || is.na(unsigned)) {
    .invalid("unsigned must be TRUE or FALSE", call. = FALSE)
  }
  body <- list(signoffs = signoffs, webhooks = webhooks)
  if (nzchar(reason)) {
    body$reason <- reason
  }
  expected <- list(action = "stop", decided_by = "owner", reason_hash = .stop_reason_hash(reason))
  if (unsigned) {
    expected$signed <- "unsigned"
  } else {
    .check_owner_account_label(account_id)
    if (!is.null(key_id)) .require_id(key_id, "key_id")
    signer <- .active_signer(client)
    if (is.null(signer)) {
      .invalid(.STOP_UNSIGNED_NEEDS_KEY, call. = FALSE)
    }
    account <- .owner_account_label(client, account_id)
    key_id <- .owner_key_id(client, key_id)
    subject <- verdifax_account_stop_subject("stop", key_id, signoffs, webhooks, reason = reason)
    body$owner_signature <- .owner_signature(signer, account, .STOP_CHANGES[["stop"]], subject)
    expected$signed <- "owner"
    expected$signer <- signer
    expected$key_id <- key_id
  }
  .check_returned_stop(.send(client, "POST", .ACCOUNT_STOP_PATH, body), expected, body)
}

#' Lift the owner's stop.
#'
#' Calls `POST /account/resume` with the account's owner key. The client's
#' `signing_key`, the owner key's request key, always signs it, over
#' `verdifax_account_stop_subject()` with the change `account.resumed`, so a
#' client without one stops before anything is sent. It lifts only the
#' owner's stop, never Verdifax's: the account runs again only when no stop
#' stands. Sealed in the account's signal feed as `account.resumed`.
#'
#' @inheritParams verdifax_stop_account
#' @param lifts_sequence The feed place of the owner's stop, as
#'   `verdifax_get_account_stop()` shows it in `stop_sequence`. When `NULL`,
#'   it is read from there; the call stops when no owner stop stands.
#'
#' @return Parsed API response list as `verdifax_stop_account()` returns it.
#'   The call stops with an error when the record does not carry the
#'   action, `decided_by` owner, `lifts_sequence`, key, reason hash and
#'   signature sent.
#'
#' @export
verdifax_resume_account <- function(client, lifts_sequence = NULL, reason = NULL, key_id = NULL,
                                    account_id = NULL) {
  reason <- .stop_reason(reason)
  if (!is.null(lifts_sequence)) .require_id(lifts_sequence, "lifts_sequence")
  if (!is.null(key_id)) .require_id(key_id, "key_id")
  .check_owner_account_label(account_id)
  signer <- .active_signer(client)
  if (is.null(signer)) {
    .invalid(.RESUME_NEEDS_KEY, call. = FALSE)
  }
  if (is.null(lifts_sequence)) {
    holds <- verdifax_get_account_stop(client)[["holds"]]
    owner <- Filter(function(h) is.list(h) && identical(h[["holder"]], "owner"), holds)
    if (length(owner) == 0 || !.is_whole(owner[[1]][["stop_sequence"]]) || owner[[1]][["stop_sequence"]] < 1) {
      stop("no owner stop stands on this account, so nothing was lifted", call. = FALSE)
    }
    lifts_sequence <- owner[[1]][["stop_sequence"]]
  }
  lifts_sequence <- as.vector(lifts_sequence)
  account <- .owner_account_label(client, account_id)
  key_id <- .owner_key_id(client, key_id)
  subject <- verdifax_account_stop_subject("resume", key_id, lifts_sequence = lifts_sequence, reason = reason)
  body <- list(lifts_sequence = lifts_sequence)
  if (nzchar(reason)) {
    body$reason <- reason
  }
  body$owner_signature <- .owner_signature(signer, account, .STOP_CHANGES[["resume"]], subject)
  expected <- list(action = "resume", decided_by = "owner", reason_hash = .stop_reason_hash(reason),
                   key_id = key_id, lifts = lifts_sequence, signed = "owner", signer = signer)
  .check_returned_stop(.send(client, "POST", .ACCOUNT_RESUME_PATH, body), expected, body)
}

#' Read the account's stops.
#'
#' Calls `GET /account/stop` with the account's owner key. Reading changes
#' nothing.
#'
#' @inheritParams verdifax_get_account
#'
#' @return Parsed API response list with `ok`, `account_id`, `stopped`
#'   (`TRUE` while any stop stands), `holds` (each stop standing: `holder`,
#'   `"owner"` or `"verdifax"`, `stop_sequence`, its feed place,
#'   `stopped_at` and `scope`), `verdifax_stop`, the owner's setting
#'   (`"allowed"` or `"blocked"`), and `runs_in_progress`.
#'
#' @export
verdifax_get_account_stop <- function(client) {
  .perform(.get(client, .ACCOUNT_STOP_PATH))
}

#' Place Verdifax's own stop on an account.
#'
#' Calls `POST /admin/accounts/{id}/stop` with an admin key. Sealed in the
#' account's feed as `account.stopped` with `decided_by` `verdifax_admin`.
#' The server refuses it with HTTP 409 while the owner blocks Verdifax stops
#' (`verdifax_set_account_setting(client, "verdifax-stop", "blocked")`), or
#' while Verdifax's stop already stands. It never touches a key, and the
#' owner's own stop is separate: each holder lifts only its own.
#'
#' @inheritParams verdifax_health
#' @param account_id The account's numeric id, a positive whole number, as
#'   `verdifax_admin_list_accounts()` lists it in `id`.
#' @inheritParams verdifax_stop_account
#'
#' @return Parsed API response list as `verdifax_stop_account()` returns it.
#'   The call stops with an error when the record does not carry the action,
#'   `decided_by` `verdifax_admin`, scope and reason hash sent, or carries an
#'   owner signature.
#'
#' @export
verdifax_admin_stop_account <- function(client, account_id, signoffs = "accept", webhooks = "continue",
                                        reason = NULL) {
  id <- .require_id(account_id, "account_id")
  body <- list(signoffs = .stop_choice(signoffs, "signoffs", .STOP_SIGNOFFS),
               webhooks = .stop_choice(webhooks, "webhooks", .STOP_WEBHOOKS))
  reason <- .stop_reason(reason)
  if (nzchar(reason)) {
    body$reason <- reason
  }
  expected <- list(action = "stop", decided_by = "verdifax_admin", reason_hash = .stop_reason_hash(reason),
                   signed = "admin")
  .check_returned_stop(.send(client, "POST", paste0(.ADMIN_ACCOUNTS_PATH, "/", id, "/stop"), body), expected, body)
}

#' Lift Verdifax's own stop on an account.
#'
#' Calls `POST /admin/accounts/{id}/resume` with an admin key. It never
#' lifts the owner's stop. Sealed as `account.resumed` with `decided_by`
#' `verdifax_admin`.
#'
#' @inheritParams verdifax_admin_stop_account
#' @param lifts_sequence Optional feed place of Verdifax's stop; when given,
#'   the server refuses it (HTTP 409) unless it names the stop that stands.
#' @param reason Optional reason, at most 1000 bytes of UTF-8. Only its
#'   SHA-256 is sealed.
#'
#' @return Parsed API response list as `verdifax_stop_account()` returns it.
#'
#' @export
verdifax_admin_resume_account <- function(client, account_id, lifts_sequence = NULL, reason = NULL) {
  id <- .require_id(account_id, "account_id")
  body <- list()
  if (!is.null(lifts_sequence)) {
    .require_id(lifts_sequence, "lifts_sequence")
    body$lifts_sequence <- as.vector(lifts_sequence)
  }
  reason <- .stop_reason(reason)
  if (nzchar(reason)) {
    body$reason <- reason
  }
  expected <- list(action = "resume", decided_by = "verdifax_admin", reason_hash = .stop_reason_hash(reason),
                   lifts = body$lifts_sequence, signed = "admin")
  .check_returned_stop(
    .send(client, "POST", paste0(.ADMIN_ACCOUNTS_PATH, "/", id, "/resume"), if (length(body) == 0) NULL else body),
    expected, body
  )
}
