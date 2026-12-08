# ----------------------------------------------------------------------------
# verdifax, run retrieval, evidence export and batch runs
# ----------------------------------------------------------------------------

.BATCH_MAX_ROWS <- 1000L
.HEADER_EXPORT_TOTAL <- "X-Verdifax-Total"
.HEADER_EXPORT_TRUNCATED <- "X-Verdifax-Truncated"


# ── Requests ────────────────────────────────────────────────────────────────

# Drops the unset values, so the server applies its defaults. A number
# is written out in full, because R would otherwise send 1e+05.
.query <- function(...) {
  values <- list(...)
  values <- values[!vapply(values, function(v) is.null(v) || identical(v, ""), logical(1))]
  lapply(values, function(v) {
    if (is.numeric(v)) format(v, scientific = FALSE, trim = TRUE) else v
  })
}

.run_path <- function(run_id, suffix = "") {
  if (!is.numeric(run_id) || length(run_id) != 1 || is.na(run_id) || !is.finite(run_id) ||
      run_id <= 0 || run_id != floor(run_id)) {
    .invalid("run_id must be a positive whole number", call. = FALSE)
  }
  paste0("/runs/", format(run_id, scientific = FALSE, trim = TRUE), suffix)
}

.get <- function(client, path, query = NULL) {
  req <- .build_request(client, path, NULL, method = "GET", query = query)
  httr2::req_error(req, body = .error_detail)
}

# A key's own runs are exported from /runs/export and its account's, by the
# owner key, from /account/runs/export, with the same query and formats.
.RUNS_EXPORT_PATH <- "/runs/export"
.ACCOUNT_RUNS_EXPORT_PATH <- "/account/runs/export"

.export_query <- function(from, to, job_id, format) {
  if (!is.null(job_id)) {
    .check_job_name(job_id, "job_id")
  }
  .query(from = from, to = to, job_id = job_id, format = format)
}

.export_runs_json <- function(client, path, from, to, job_id) {
  .perform(.get(client, path, .export_query(from, to, job_id, "json")))
}

# `total` and `truncated` come from the response headers. Without them the
# call stops, so that a cut-off export cannot pass for a complete one.
.export_runs_csv <- function(client, path, from, to, job_id, json_export) {
  resp <- httr2::req_perform(.get(client, path, .export_query(from, to, job_id, "csv")))
  total <- httr2::resp_header(resp, .HEADER_EXPORT_TOTAL)
  truncated <- httr2::resp_header(resp, .HEADER_EXPORT_TRUNCATED)
  if (is.null(total) || !grepl("^[0-9]+$", total) ||
      is.null(truncated) || !truncated %in% c("true", "false")) {
    stop(
      "the server did not report ", .HEADER_EXPORT_TOTAL, " and ",
      .HEADER_EXPORT_TRUNCATED,
      ", so this CSV may be cut off; use ", json_export, "() instead",
      call. = FALSE
    )
  }
  list(
    csv = httr2::resp_body_string(resp),
    total = as.numeric(total),
    truncated = identical(truncated, "true")
  )
}


# ── Runs ────────────────────────────────────────────────────────────────────

#' Ask the server to recompute a recorded run's manifest hash.
#'
#' Calls `GET /runs/{id}/verify`. The server recomputes the manifest
#' hash from the run's stored fields and compares it with the hash it
#' recorded. It does not re-run the pipeline, and it is a check
#' performed by Verdifax. For an independent offline check of the
#' sealed audit bundle, use the open-source `verdifax-verify` CLI.
#'
#' @param client A client handle from `verdifax_client()`.
#' @param run_id The server-side run ID.
#'
#' @return Parsed API response list with `verified`, `manifest_hash`
#'   and `recomputed_hash`. A run recorded as a stage error has no
#'   stored manifest, so `verified` is `FALSE` with a `reason`.
#'
#' @export
verdifax_verify_run <- function(client, run_id) {
  .perform(.get(client, .run_path(run_id, "/verify")))
}

#' Fetch one run.
#'
#' @inheritParams verdifax_verify_run
#'
#' @return Parsed API response list with the run's fields and, when
#'   the server stored one, `manifest`.
#'
#' @export
verdifax_get_run <- function(client, run_id) {
  .perform(.get(client, .run_path(run_id)))
}

#' List this key's runs.
#'
#' @param client A client handle from `verdifax_client()`.
#' @param limit Optional page size. The server caps it at 500.
#' @param offset Optional number of rows to skip.
#' @param lenient `TRUE` asks the server to ignore or replace a value it
#'   cannot read instead of refusing the request with HTTP 400.
#'
#' @return Parsed API response list with `total`, `limit`, `offset`
#'   and `runs`. Each run holds `api_key_id`, the id of the key that
#'   requested it.
#'
#' @export
verdifax_list_runs <- function(client, limit = NULL, offset = NULL, lenient = FALSE) {
  .perform(.get(client, "/runs", .query(limit = limit, offset = offset, lenient = if (isTRUE(lenient)) "1" else NULL)))
}

#' Search this key's runs.
#'
#' @inheritParams verdifax_list_runs
#' @param manifest_hash Optional. Matches a hash that starts with this
#'   value.
#' @param program_id Optional program ID.
#' @param route_id Optional route identifier.
#' @param status Optional run status, for example `"ok"`.
#' @param from,to Optional RFC 3339 times. One the server cannot read is
#'   refused with HTTP 400 unless `lenient = TRUE`, which asks the server
#'   to leave it out instead.
#'
#' @return Parsed API response list with `total`, `limit`, `offset`
#'   and `runs`.
#'
#' @export
verdifax_search_runs <- function(client,
                                 manifest_hash = NULL,
                                 program_id = NULL,
                                 route_id = NULL,
                                 status = NULL,
                                 from = NULL,
                                 to = NULL,
                                 limit = NULL,
                                 offset = NULL,
                                 lenient = FALSE) {
  query <- .query(
    manifest_hash = manifest_hash,
    program_id = program_id,
    route_id = route_id,
    status = status,
    from = from,
    to = to,
    limit = limit,
    offset = offset,
    lenient = if (isTRUE(lenient)) "1" else NULL
  )
  .perform(.get(client, "/runs/search", query))
}


# ── Evidence export ─────────────────────────────────────────────────────────

#' Export the runs the server holds for this key in a period.
#'
#' Failures are included, up to 10,000 rows. `truncated` is `TRUE` when
#' the period holds more. The list states what was stored, not a
#' verdict, and a call that never reached Verdifax cannot appear in it.
#'
#' @param client A client handle from `verdifax_client()`.
#' @param from Optional RFC 3339 time, inclusive.
#' @param to Optional RFC 3339 time, exclusive. Defaults to the time of
#'   the request.
#' @param job_id Optional job. Limits the export to that job's runs.
#'
#' @return Parsed API response list with `to`, `total`, `returned`,
#'   `truncated`, `by_status` and `runs`. New rows hold `anchor_source`,
#'   `job_id` and `step_id`, and every row holds `api_key_id`, the id of
#'   the key that requested the run. In the CSV, `api_key_id` is the last
#'   column, after `step_id`.
#'
#' @export
verdifax_export_runs <- function(client, from = NULL, to = NULL, job_id = NULL) {
  .export_runs_json(client, .RUNS_EXPORT_PATH, from, to, job_id)
}

#' Export the same rows as `verdifax_export_runs()` as CSV.
#'
#' `total` and `truncated` come from the response headers. Check
#' `truncated`: when `TRUE`, the CSV is missing rows for the period. The
#' call stops with an error when the server does not send those headers,
#' so that a cut-off export cannot pass for a complete one.
#'
#' @inheritParams verdifax_export_runs
#'
#' @return A list with `csv`, the CSV text as a single string, `total`,
#'   the runs held for the period, and `truncated`.
#'
#' @export
verdifax_export_runs_csv <- function(client, from = NULL, to = NULL, job_id = NULL) {
  .export_runs_csv(client, .RUNS_EXPORT_PATH, from, to, job_id, "verdifax_export_runs")
}


# ── Batch runs ──────────────────────────────────────────────────────────────

.batch_row <- function(row) {
  if (!is.list(row) || is.null(names(row)) || any(!nzchar(names(row)))) {
    .invalid(
      "each run must be a named list with the arguments of verdifax_attest()",
      call. = FALSE
    )
  }
  # The server refuses a field it does not know with HTTP 400, for the whole
  # batch, so a misspelt one is refused here, before sending.
  unknown <- setdiff(names(row), .EXECUTE_FIELDS)
  if (length(unknown) > 0) {
    .invalid("a run has an unknown field: ", paste(unknown, collapse = ", "), call. = FALSE)
  }
  # The server reads payload_text and drops payload when both are given, so
  # a row holding both is refused rather than losing one of them.
  if (!is.null(row[["payload"]]) && !is.null(row[["payload_text"]])) {
    .invalid("a run holds both payload and payload_text; give one of them", call. = FALSE)
  }
  known <- c(
    "payload", "program_id", "route_id", "registry_record_hash",
    "reproducibility_context", "ai_output_text", "attested_context",
    "request_substance", "authorization_chain", "regulatory_scaffolding",
    "causal_graph", "job", "policy_context", "expected_policy_hash"
  )
  body <- .execute_fields(
    payload = row[["payload"]],
    program_id = row[["program_id"]],
    route_id = row[["route_id"]],
    registry_record_hash = row[["registry_record_hash"]],
    reproducibility_context = row[["reproducibility_context"]],
    ai_output_text = row[["ai_output_text"]],
    attested_context = row[["attested_context"]],
    request_substance = row[["request_substance"]],
    authorization_chain = row[["authorization_chain"]],
    regulatory_scaffolding = row[["regulatory_scaffolding"]],
    causal_graph = row[["causal_graph"]],
    job = row[["job"]],
    policy_context = row[["policy_context"]],
    expected_policy_hash = row[["expected_policy_hash"]]
  )
  # A NULL element would reach the wire as {}, and the server would
  # refuse the whole batch instead of this row.
  body <- body[!vapply(body, is.null, logical(1))]
  # A field built from the row above wins over the same field given as is. A
  # name twice would reach the wire as "payload_text.1", and the server would
  # refuse the whole batch.
  extra <- row[setdiff(names(row), known)]
  c(body, extra[setdiff(names(extra), names(body))])
}

# Each result gets the text its row signed. The server answers one result
# per row, in order, with its index, so an answer with another count, a
# result that is not an object or a result out of place stops the call:
# pairing it by position would give a result another row's text.
.add_signed_requests <- function(result, rows) {
  results <- result[["results"]]
  if (!is.list(results) || !is.null(names(results)) || length(results) != length(rows)) {
    stop(
      "the server's batch answer holds ", if (is.list(results)) length(results) else "no list of",
      " results for the ", length(rows), " runs sent",
      call. = FALSE
    )
  }
  for (i in seq_along(rows)) {
    row_result <- results[[i]]
    index <- if (is.list(row_result)) row_result[["index"]]
    if (!is.list(row_result) || is.null(names(row_result)) ||
        !is.numeric(index) || length(index) != 1 || is.na(index) || index != i - 1) {
      stop("the server's batch answer has no result ", i - 1, " in its place", call. = FALSE)
    }
  }
  for (i in seq_along(rows)) {
    results[[i]]$signed_request <- rows[[i]][["signed_request"]]
  }
  result$results <- results
  result
}

#' Send up to 1,000 runs in one request.
#'
#' Calls `POST /execute/batch`. The rows' values are not checked here:
#' the server reports a bad row in that row's result, and a failed row
#' does not stop the call. The exceptions stop the call before anything is
#' sent: a field name the server does not know, in a row or in its
#' `attested_context`, and a bad `job` block, `policy_context` or
#' `expected_policy_hash`. With a `signing_key`, each row carries
#' its own signature and nonce, and its result holds `signed_request`.
#'
#' This is one POST and it is never retried. After a timeout the server
#' may have run some or all of the rows.
#'
#' @param client A client handle from `verdifax_client()`.
#' @param runs A list of rows. Each row is a named list with the
#'   argument names of `verdifax_attest()`.
#'
#' @return Parsed API response list with `total`, `successful`,
#'   `failed`, `duration_ms` and `results`. Each result holds
#'   `record_hash` when the row left a record.
#'
#' @export
verdifax_execute_batch <- function(client, runs) {
  if (!is.list(runs) || !is.null(names(runs))) {
    .invalid("runs must be an unnamed list of rows", call. = FALSE)
  }
  if (length(runs) == 0) {
    .invalid("verdifax_execute_batch needs at least one run", call. = FALSE)
  }
  if (length(runs) > .BATCH_MAX_ROWS) {
    .invalid(
      "verdifax_execute_batch accepts at most ", .BATCH_MAX_ROWS,
      " runs (got ", length(runs), ")",
      call. = FALSE
    )
  }
  rows <- lapply(runs, function(row) .attach_signature(client, .batch_row(row)))
  req <- .build_request(client, "/execute/batch", list(runs = rows))
  .add_signed_requests(.perform(httr2::req_error(req, body = .error_detail)), rows)
}

#' The most rows one batch can hold.
#'
#' @return The row limit of `verdifax_execute_batch()`.
#' @export
verdifax_max_batch_rows <- function() {
  .BATCH_MAX_ROWS
}
