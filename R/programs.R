# ----------------------------------------------------------------------------
# verdifax, the account's own program list (December 20, 2026)
# ----------------------------------------------------------------------------

.ACCOUNT_PROGRAMS_PATH <- "/account/programs"
.ACCOUNT_PROGRAMS_REVOKE_PATH <- "/account/programs/revoke"
.PROGRAM_REGISTERED_CHANGE <- "program.registered"
.PROGRAM_REVOKED_CHANGE <- "program.revoked"
# SEV_SNP_VM: the program runs only on a server that can make hardware
# reports; whether a run must carry a verified one is the account's hardware
# requirement. NONE_DEVELOPMENT: a run may run with or without hardware.
# TPM2_PHYSICAL is registered but refused at run time until it is attestable.
.PROGRAM_HARDWARE_CLASSES <- c("SEV_SNP_VM", "NONE_DEVELOPMENT", "TPM2_PHYSICAL")
.PROGRAM_MAX_VERSION_BYTES <- 64
.PROGRAM_MAX_ROUTES <- 256
.PROGRAM_MAX_ROUTE_BYTES <- 200

.byte_count <- function(value) {
  length(.utf8_bytes(value))
}

#' The hash of a program record, as the server computes it.
#'
#' SHA-256 over `program.registry.v1.` followed by the program id, version,
#' program hash, hardware class and each route in sorted (byte) order, each
#' written as its length in UTF-8 bytes, a colon and the field. The owner
#' signs this hash to register or revoke the record.
#'
#' @param program_id,program_version,program_hash,hardware_class Single strings.
#' @param routes A character vector of route names.
#'
#' @return The record hash, 64 lowercase hex characters.
#'
#' @export
verdifax_program_record_hash <- function(program_id, program_version, program_hash, hardware_class, routes) {
  fields <- c(program_id, program_version, program_hash, hardware_class,
              sort(enc2utf8(as.character(routes)), method = "radix"))
  text <- paste0("program.registry.v1.",
                 paste0(vapply(fields, .byte_count, numeric(1)), ":", fields, collapse = ""))
  paste(as.character(openssl::sha256(.utf8_bytes(text))), collapse = "")
}

# A program record checked as the server checks it; returns the routes.
.check_program_record <- function(program_id, program_version, program_hash, hardware_class, routes) {
  verdifax_validate_hex64(program_id, "program_id")
  verdifax_validate_hex64(program_hash, "program_hash")
  if (!is.character(program_version) || length(program_version) != 1 || is.na(program_version) ||
      .byte_count(program_version) < 1 || .byte_count(program_version) > .PROGRAM_MAX_VERSION_BYTES) {
    .invalid("program_version must be 1 to ", .PROGRAM_MAX_VERSION_BYTES, " bytes", call. = FALSE)
  }
  if (!is.character(hardware_class) || length(hardware_class) != 1 || is.na(hardware_class) ||
      !hardware_class %in% .PROGRAM_HARDWARE_CLASSES) {
    .invalid("hardware_class must be ", paste(.PROGRAM_HARDWARE_CLASSES, collapse = ", "), call. = FALSE)
  }
  if (!is.character(routes) || length(routes) < 1 || length(routes) > .PROGRAM_MAX_ROUTES || anyNA(routes)) {
    .invalid("routes must hold 1 to ", .PROGRAM_MAX_ROUTES, " route names", call. = FALSE)
  }
  bytes <- vapply(routes, .byte_count, numeric(1))
  if (any(bytes < 1) || any(bytes > .PROGRAM_MAX_ROUTE_BYTES)) {
    .invalid("each route must be 1 to ", .PROGRAM_MAX_ROUTE_BYTES, " bytes", call. = FALSE)
  }
  if (anyDuplicated(routes)) {
    .invalid("routes must name each route once", call. = FALSE)
  }
  as.vector(routes)
}

# The sealed change must carry the action, the record hash, decided_by owner
# and the owner signature that were sent, or the call stops.
.check_returned_program_change <- function(record, action, record_hash, body, signer) {
  same <- is.list(record) &&
    identical(record[["action"]], action) &&
    identical(record[["value"]], record_hash) &&
    identical(record[["decided_by"]], "owner") &&
    .same_owner_signature(record[["owner_signature"]], body$owner_signature, signer)
  if (!same) {
    stop("the server returned a program change that does not carry the action, record hash, ",
         "decided_by owner and owner_signature that were sent", call. = FALSE)
  }
}

#' Register a program record in the account's own list.
#'
#' Calls `POST /account/programs` with the owner key. A run of an account
#' whose program check is required (`"program-check"`, see
#' `verdifax_set_account_setting()`; production's default) is refused before
#' transport unless it names an active record of its own account's list by
#' its `registry_record_hash`. The client computes the record's hash
#' (`verdifax_program_record_hash()`) and its request key signs
#' `program.registered` over it; the change is sealed in the account's
#' signal feed. Registering the same record again changes nothing and seals
#' nothing; the same program and version with other content is refused with
#' HTTP 409.
#'
#' @inheritParams verdifax_set_account_setting
#' @param program_id 64 lowercase hex characters naming the program; runs
#'   send it as `program_id`.
#' @param program_version The owner's label for this version, 1 to 64 bytes.
#' @param program_hash 64 lowercase hex characters: the SHA-256 of the
#'   program's content as the owner defines it.
#' @param hardware_class `"SEV_SNP_VM"` (the program runs only on a server
#'   that can make hardware reports; the account's hardware requirement
#'   decides whether a run must carry one), `"NONE_DEVELOPMENT"` (with or
#'   without hardware) or `"TPM2_PHYSICAL"` (refused at run time until
#'   attestable).
#' @param routes The routes the program may run on, 1 to 256, each once.
#'
#' @return Parsed API response list with `ok`, `record` (with
#'   `record_hash`, the value runs send as `registry_record_hash`) and
#'   `account_change`, the sealed record, or `NULL` when the record was
#'   already registered. The call stops with an error when the record has
#'   another hash than the client computed, or the sealed change does not
#'   carry what was sent.
#'
#' @export
verdifax_register_account_program <- function(client, program_id, program_version, program_hash,
                                              hardware_class, routes, account_id = NULL) {
  routes <- .check_program_record(program_id, program_version, program_hash, hardware_class, routes)
  .check_owner_account_label(account_id)
  signer <- .active_signer(client)
  if (is.null(signer)) {
    .invalid(.OWNER_CHANGE_UNSIGNED, call. = FALSE)
  }
  account <- .owner_account_label(client, account_id)
  record_hash <- verdifax_program_record_hash(program_id, program_version, program_hash, hardware_class, routes)
  body <- list(
    program_id = as.vector(program_id),
    program_version = as.vector(program_version),
    program_hash = as.vector(program_hash),
    hardware_class = as.vector(hardware_class),
    routes = as.list(routes),
    owner_signature = .owner_signature(signer, account, .PROGRAM_REGISTERED_CHANGE, record_hash)
  )
  result <- .send(client, "POST", .ACCOUNT_PROGRAMS_PATH, body)
  record <- if (is.list(result)) result[["record"]]
  if (!is.list(record) || !identical(record[["record_hash"]], record_hash)) {
    stop("the server's program record has another record_hash than this client computed", call. = FALSE)
  }
  if (!("account_change" %in% names(result))) {
    stop("the server's answer has no account_change", call. = FALSE)
  }
  if (!is.null(result[["account_change"]])) {
    .check_returned_program_change(result[["account_change"]], .PROGRAM_REGISTERED_CHANGE, record_hash, body, signer)
  }
  result
}

#' Revoke a program record of the account's own list.
#'
#' Calls `POST /account/programs/revoke` with the owner key. The client's
#' request key signs `program.revoked` over the record hash; the change is
#' sealed in the account's signal feed, and a later run naming the record is
#' refused. The server answers HTTP 404 for a record the list does not hold
#' and 409 for one already revoked.
#'
#' @inheritParams verdifax_set_account_setting
#' @param record_hash The program record's hash, 64 lowercase hex characters.
#'
#' @return Parsed API response list with `ok`, `record_hash`, `revoked` and
#'   `account_change`. The call stops with an error when the sealed change
#'   does not carry what was sent.
#'
#' @export
verdifax_revoke_account_program <- function(client, record_hash, account_id = NULL) {
  verdifax_validate_hex64(record_hash, "record_hash")
  .check_owner_account_label(account_id)
  signer <- .active_signer(client)
  if (is.null(signer)) {
    .invalid(.OWNER_CHANGE_UNSIGNED, call. = FALSE)
  }
  account <- .owner_account_label(client, account_id)
  record_hash <- as.vector(record_hash)
  body <- list(
    record_hash = record_hash,
    owner_signature = .owner_signature(signer, account, .PROGRAM_REVOKED_CHANGE, record_hash)
  )
  result <- .send(client, "POST", .ACCOUNT_PROGRAMS_REVOKE_PATH, body)
  .check_returned_program_change(if (is.list(result)) result[["account_change"]], .PROGRAM_REVOKED_CHANGE,
                                 record_hash, body, signer)
  result
}

#' List the account's own program records.
#'
#' Calls `GET /account/programs` with the owner key.
#'
#' @inheritParams verdifax_get_account
#'
#' @return Parsed API response list with `ok`, `count`, `records` (newest
#'   first, each with `record_hash` and `status` `"active"` or `"revoked"`)
#'   and `program_check`, the check the account's runs run under: `value`
#'   (`"required"` or `"not_required"`) and `source` (`"account"`,
#'   `"default"` or `"server"`).
#'
#' @export
verdifax_list_account_programs <- function(client) {
  .perform(.get(client, .ACCOUNT_PROGRAMS_PATH))
}
