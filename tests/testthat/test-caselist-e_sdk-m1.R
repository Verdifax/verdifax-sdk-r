# Case list group e_sdk, part m1: SDK methods for execute, batch,
# verify-determinism, the job helper, and runs and records. Each test is
# named after its case ID and checks the "Right answer" column of
# the Verdifax case list E-sdks-connector-cli.md. Requests are answered
# by a mock, except one refused connection to 127.0.0.1; nothing leaves this
# machine. Checks that need a signing key are skipped when sodium is not
# installed.

.esdk_m1_p <- strrep("a", 64)
.esdk_m1_r <- strrep("b", 64)
.esdk_m1_ok <- "{\"ok\":true,\"run_id\":1,\"record_hash\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"manifest\":{\"ManifestHash\":\"9999999999999999999999999999999999999999999999999999999999999999\"}}"

esdk_m1_client <- function(...) {
  verdifax_client(base_url = "http://mock.invalid", api_key = "k", retry_base_delay = 0, ...)
}

esdk_m1_response <- function(text, status = 200, type = "application/json", headers = list()) {
  lines <- c(paste0("Content-Type: ", type), unlist(Map(function(n, v) paste0(n, ": ", v), names(headers), headers)))
  httr2::response(status_code = status, headers = lines, body = charToRaw(text))
}

esdk_m1_wire <- function(req) {
  body <- req$body
  if (is.null(body) || is.null(body$data)) {
    return(NULL)
  }
  as.character(do.call(jsonlite::toJSON, c(list(body$data), body$params)))
}

# Runs `code`, answers each request with `replies` in turn, and returns each
# request: its method, path, query, exact wire JSON and whether it would be
# retried (a retry policy on the request).
esdk_m1_capture <- function(code, replies = list(esdk_m1_response(.esdk_m1_ok))) {
  sent <- list()
  mock <- function(req) {
    url <- httr2::url_parse(httr2::req_get_url(req))
    sent[[length(sent) + 1]] <<- list(
      method = httr2::req_get_method(req),
      path = url$path,
      query = url$query,
      json = esdk_m1_wire(req),
      retried = !is.null(req$policies$retry_max_tries)
    )
    replies[[min(length(sent), length(replies))]]
  }
  httr2::with_mocked_responses(mock, code)
  sent
}

esdk_m1_body <- function(entry) jsonlite::fromJSON(entry$json, simplifyVector = FALSE)

esdk_m1_attest <- function(client, payload = "p", ...) {
  verdifax_attest(client, payload, .esdk_m1_p, "r", .esdk_m1_r, ...)
}

esdk_m1_row <- function(...) {
  utils::modifyList(list(payload = "p", program_id = .esdk_m1_p, route_id = "r", registry_record_hash = .esdk_m1_r), list(...))
}

esdk_m1_capture_error <- function(code) tryCatch({ code; NULL }, error = function(e) e)

# E-exec-04
test_that("E-exec-04: a route_id of 256 printable characters, and one with dots, slashes and spaces, is sent unchanged", {
  routes <- c(strrep("~", 256), "a.b/c d.e/f g")
  sent <- esdk_m1_capture(for (route in routes) verdifax_attest(esdk_m1_client(), "p", .esdk_m1_p, route, .esdk_m1_r))
  expect_equal(vapply(sent, function(s) esdk_m1_body(s)$route_id, character(1)), routes)
  expect_error(verdifax_attest(esdk_m1_client(), "p", .esdk_m1_p, strrep("a", 257), .esdk_m1_r))
})

# E-exec-08 (regression test: tests/testthat/test-case-list.R "case E-exec-08: a binary payload is sent as unwrapped base64, as the other SDKs send it")
test_that("E-exec-08: a binary payload longer than 54 bytes is one line of standard base64", {
  bytes <- as.raw(c(0xff, 0xfe, 0x00, 1:99))
  sent <- esdk_m1_capture(esdk_m1_attest(esdk_m1_client(), bytes))
  payload <- esdk_m1_body(sent[[1]])$payload
  expect_false(grepl("\n", payload, fixed = TRUE))
  expect_identical(jsonlite::base64_dec(payload), bytes)
  expect_equal(nchar(payload), 4 * ceiling(length(bytes) / 3))
})

# E-exec-09 (regression test: tests/testthat/test-case-list.R "case E-exec-09: UTF-8 bytes holding a zero byte are sent as payload_text")
test_that("E-exec-09: valid UTF-8 bytes holding a zero byte are sent as payload_text", {
  sent <- esdk_m1_capture(esdk_m1_attest(esdk_m1_client(), as.raw(c(0x68, 0x69, 0x00, 0x21))))
  expect_match(sent[[1]]$json, "\"payload_text\":\"hi\\u0000!\"", fixed = TRUE)
  expect_false(grepl("\"payload\":", sent[[1]]$json, fixed = TRUE))
})

# E-exec-14
test_that("E-exec-14: an empty ai_output_text is left out of the body", {
  sent <- esdk_m1_capture(esdk_m1_attest(esdk_m1_client(), ai_output_text = ""))
  expect_false("ai_output_text" %in% names(esdk_m1_body(sent[[1]])))
})

# E-exec-17
test_that("E-exec-17: an empty attested_context is sent as attested false", {
  sent <- esdk_m1_capture({
    esdk_m1_attest(esdk_m1_client(), attested_context = list())
    esdk_m1_attest(esdk_m1_client(), attested_context = list(actor_id = "", model_name = ""))
  })
  for (s in sent) expect_false(esdk_m1_body(s)$attested_context$attested)
})

# E-exec-18
test_that("E-exec-18: an attested_context key the server does not read is refused before sending", {
  sent <- esdk_m1_capture({
    expect_error(esdk_m1_attest(esdk_m1_client(), attested_context = list(actor_idd = "a")), "unknown field")
    expect_error(verdifax_execute_batch(esdk_m1_client(), list(esdk_m1_row(attested_context = list(actor_idd = "a")))), "unknown field")
  })
  expect_length(sent, 0)
})

# E-exec-25 (regression test: tests/testthat/test-case-list.R "case E-exec-25: an empty block is sent as a JSON object")
test_that("E-exec-25: an empty list() block is sent as a JSON object", {
  sent <- esdk_m1_capture(esdk_m1_attest(
    esdk_m1_client(),
    request_substance = list(), authorization_chain = list(),
    regulatory_scaffolding = list(), causal_graph = list()
  ))
  for (name in c("request_substance", "authorization_chain", "regulatory_scaffolding", "causal_graph")) {
    expect_match(sent[[1]]$json, paste0("\"", name, "\":{}"), fixed = TRUE)
  }
})

# E-exec-29
test_that("E-exec-29: job hash lists over the server's limits or holding a non-hex string are not checked on the client", {
  previous <- sprintf("%064d", 0:64)
  external <- c(sprintf("%064d", 0:16), "not-hex")
  sent <- esdk_m1_capture(esdk_m1_attest(
    esdk_m1_client(),
    job = list(job_id = "j", step_id = "s", previous_record_hashes = previous, external_previous = external)
  ))
  job <- esdk_m1_body(sent[[1]])$job
  expect_length(job$previous_record_hashes, 65)
  expect_length(job$external_previous, 18)
  expect_true("not-hex" %in% unlist(job$external_previous))
})

# E-exec-35
test_that("E-exec-35: R sends mfa_satisfied FALSE and session_age_seconds 0", {
  sent <- esdk_m1_capture(esdk_m1_attest(
    esdk_m1_client(),
    attested_context = list(actor_id = "u1"),
    policy_context = list(mfa_satisfied = FALSE, session_age_seconds = 0)
  ))
  expect_match(sent[[1]]$json, "\"mfa_satisfied\":false", fixed = TRUE)
  expect_match(sent[[1]]$json, "\"session_age_seconds\":0", fixed = TRUE)
})

# E-exec-38
test_that("E-exec-38: expected_policy_hash refused with 409 stops with an API error, not a stage error, never retried", {
  err <- NULL
  sent <- esdk_m1_capture(
    err <- esdk_m1_capture_error(esdk_m1_attest(esdk_m1_client(), expected_policy_hash = strrep("c", 64))),
    list(esdk_m1_response("{\"ok\":false,\"error\":\"another policy is active\"}", 409))
  )
  expect_s3_class(err, "httr2_http_409")
  expect_null(err$error_stage)
  expect_length(sent, 1)
  expect_false(sent[[1]]$retried)
})

test_that("E-exec-38: the 409 error carries the signed text", {
  skip_if_not_installed("sodium")
  err <- NULL
  sent <- esdk_m1_capture(
    err <- esdk_m1_capture_error(esdk_m1_attest(esdk_m1_client(signing_key = as.raw(rep(1L, 32))), expected_policy_hash = strrep("c", 64))),
    list(esdk_m1_response("{\"ok\":false,\"error\":\"another policy is active\"}", 409))
  )
  expect_equal(err$signed_request, esdk_m1_body(sent[[1]])$signed_request)
})

# E-exec-40
test_that("E-exec-40: R attest has no request_signature argument, and a batch row passes one through", {
  expect_false("request_signature" %in% names(formals(verdifax_attest)))
  sig <- list(signature = "c2ln", signed_at = "2026-12-01T00:00:00Z", nonce = "n")
  sent <- esdk_m1_capture(
    verdifax_execute_batch(esdk_m1_client(), list(esdk_m1_row(request_signature = sig))),
    list(esdk_m1_response("{\"ok\":true,\"results\":[{\"index\":0,\"ok\":true}]}"))
  )
  expect_equal(esdk_m1_body(sent[[1]])$runs[[1]]$request_signature, sig)
})

# E-exec-44
test_that("E-exec-44: R returns a 2xx answer with no manifest as it got it", {
  out <- NULL
  esdk_m1_capture(out <- esdk_m1_attest(esdk_m1_client()), list(esdk_m1_response("{\"ok\":true,\"run_id\":3}")))
  expect_true(out$ok)
  expect_equal(out$run_id, 3)
  expect_null(out$manifest)
})

# E-exec-45
test_that("E-exec-45: POST /execute has no retry policy, and a network error carries no signed text", {
  sent <- esdk_m1_capture(esdk_m1_attest(esdk_m1_client(max_retries = 3)))
  expect_false(sent[[1]]$retried)
  refused <- verdifax_client(base_url = "http://127.0.0.1:1", api_key = "k", timeout = 5, max_retries = 3)
  err <- esdk_m1_capture_error(esdk_m1_attest(refused))
  expect_s3_class(err, "httr2_failure")
  expect_null(err$signed_request)
})

# E-exec-50
test_that("E-exec-50: a provider helper with an empty response is refused before sending", {
  sent <- esdk_m1_capture({
    expect_error(verdifax_attest_claude_response(esdk_m1_client(), "p", "", .esdk_m1_p, "r", .esdk_m1_r), "response is required")
    expect_error(verdifax_attest_openai_response(esdk_m1_client(), "p", "", .esdk_m1_p, "r", .esdk_m1_r), "response is required")
  })
  expect_length(sent, 0)
})

# E-exec-51
test_that("E-exec-51: a provider helper refuses text that is not valid UTF-8", {
  bad <- rawToChar(as.raw(c(0x61, 0xff, 0x62)))
  sent <- esdk_m1_capture({
    expect_error(verdifax_attest_claude_response(esdk_m1_client(), "p", bad, .esdk_m1_p, "r", .esdk_m1_r))
    expect_error(verdifax_attest_openai_response(esdk_m1_client(), bad, "ok", .esdk_m1_p, "r", .esdk_m1_r))
  })
  expect_length(sent, 0)
})

# E-batch-09
test_that("E-batch-09: a batch row refused by policy has ok false with its deny receipt, and the other row is sealed", {
  answer <- paste0(
    "{\"ok\":true,\"total\":2,\"successful\":1,\"failed\":1,\"results\":[",
    "{\"index\":0,\"ok\":true,\"run_id\":1,\"manifest\":{\"ManifestHash\":\"", .esdk_m1_p, "\"}},",
    "{\"index\":1,\"ok\":false,\"run_id\":2,\"error\":\"policy denied\",\"error_stage\":\"PEPG\",\"deny_receipt\":{\"fired_rule_id\":\"r1\"}}]}"
  )
  out <- NULL
  esdk_m1_capture(out <- verdifax_execute_batch(esdk_m1_client(), list(esdk_m1_row(), esdk_m1_row())), list(esdk_m1_response(answer)))
  expect_true(out$results[[1]]$ok)
  expect_equal(out$results[[1]]$manifest$ManifestHash, .esdk_m1_p)
  expect_false(out$results[[2]]$ok)
  expect_equal(out$results[[2]]$deny_receipt$fired_rule_id, "r1")
})

# E-batch-12
test_that("E-batch-12: a request_substance origin hash in a batch row is sent, not refused on the client", {
  row <- esdk_m1_row(request_substance = list(origin = list(source_ip_hash = strrep("d", 64))))
  sent <- esdk_m1_capture(verdifax_execute_batch(esdk_m1_client(), list(row)),
                          list(esdk_m1_response("{\"ok\":true,\"results\":[{\"index\":0,\"ok\":true}]}")))
  expect_equal(esdk_m1_body(sent[[1]])$runs[[1]]$request_substance$origin$source_ip_hash, strrep("d", 64))
})

# E-batch-14 (regression test: tests/testthat/test-case-list.R "case E-batch-14: a batch row with payload and payload_text is refused before sending")
test_that("E-batch-14: a batch row with payload and payload_text is refused before sending", {
  row <- esdk_m1_row(payload = "from payload", payload_text = "beside")
  sent <- esdk_m1_capture(expect_error(verdifax_execute_batch(esdk_m1_client(), list(row)), "both payload and payload_text"))
  expect_length(sent, 0)
})

# E-batch-16
test_that("E-batch-16: a whole batch answered non-2xx stops with no signed text and is never retried", {
  for (status in c(500, 503)) {
    err <- NULL
    sent <- esdk_m1_capture(
      err <- esdk_m1_capture_error(verdifax_execute_batch(esdk_m1_client(max_retries = 3), list(esdk_m1_row()))),
      list(esdk_m1_response("{\"ok\":false,\"error\":\"boom\"}", status))
    )
    expect_s3_class(err, paste0("httr2_http_", status))
    expect_null(err$signed_request)
    expect_length(sent, 1)
    expect_false(sent[[1]]$retried)
  }
})

# E-det-02
test_that("E-det-02: R verify_determinism has no job argument", {
  expect_false("job" %in% names(formals(verdifax_verify_determinism)))
})

.esdk_m1_refused_both <- paste0(
  "{\"ok\":true,\"deterministic\":true,",
  "\"first\":{\"run_id\":1,\"manifest_hash\":\"cc\",\"duration_ms\":1,\"status\":\"pepg_deny\",\"receipt\":{\"fired_rule_id\":\"r1\"}},",
  "\"second\":{\"run_id\":2,\"manifest_hash\":\"cc\",\"duration_ms\":1,\"status\":\"pepg_deny\",\"receipt\":{\"fired_rule_id\":\"r1\"}},",
  "\"diff\":{\"differs\":false,\"manifest_hash_differs\":false,\"bundle_hash_differs\":false}}"
)

# E-det-03
test_that("E-det-03: a replay refused on both sides is deterministic TRUE with the receipts kept as sent", {
  out <- NULL
  esdk_m1_capture(
    out <- verdifax_verify_determinism(esdk_m1_client(), "p", .esdk_m1_p, "r", .esdk_m1_r),
    list(esdk_m1_response(.esdk_m1_refused_both))
  )
  expect_true(out$deterministic)
  expect_equal(out$first$receipt, list(fired_rule_id = "r1"))
  expect_equal(out$second$receipt, list(fired_rule_id = "r1"))
  expect_equal(out$second$status, "pepg_deny")
})

# E-det-04
test_that("E-det-04: a refused determinism check stops with an API error holding record_hash, never retried", {
  for (status in c(409, 422)) {
    err <- NULL
    sent <- esdk_m1_capture(
      err <- esdk_m1_capture_error(verdifax_verify_determinism(esdk_m1_client(max_retries = 3), "p", .esdk_m1_p, "r", .esdk_m1_r)),
      list(esdk_m1_response("{\"ok\":false,\"error\":\"refused\",\"error_stage\":\"PEPG\",\"record_hash\":\"\"}", status))
    )
    expect_s3_class(err, paste0("httr2_http_", status))
    expect_null(err$record_hash)
    expect_length(sent, 1)
    expect_false(sent[[1]]$retried)
  }
})

test_that("E-det-04: a refused signed determinism check carries the signed text", {
  skip_if_not_installed("sodium")
  err <- NULL
  sent <- esdk_m1_capture(
    err <- esdk_m1_capture_error(verdifax_verify_determinism(esdk_m1_client(signing_key = as.raw(rep(1L, 32))), "p", .esdk_m1_p, "r", .esdk_m1_r)),
    list(esdk_m1_response("{\"ok\":false,\"error\":\"refused\"}", 409))
  )
  expect_equal(err$signed_request, esdk_m1_body(sent[[1]])$signed_request)
})

# E-mjob-12
test_that("E-mjob-12: the same step id run twice overwrites the first's recorded hash", {
  job <- verdifax_job(esdk_m1_client(), "j")
  record <- function(h) esdk_m1_response(sprintf("{\"ok\":true,\"run_id\":1,\"record_hash\":\"%s\"}", strrep(h, 64)))
  esdk_m1_capture({
    verdifax_job_step(job, "s", payload = "a", program_id = .esdk_m1_p, route_id = "r", registry_record_hash = .esdk_m1_r)
    verdifax_job_step(job, "s", payload = "b", program_id = .esdk_m1_p, route_id = "r", registry_record_hash = .esdk_m1_r, after = list())
  }, list(record("1"), record("2")))
  expect_equal(job$record_hashes, c(s = strrep("2", 64)))
})

# E-runs-07
test_that("E-runs-07: an empty X-Verdifax-Allowed-Tools header gives an empty list", {
  out <- "unset"
  esdk_m1_capture(
    out <- verdifax_get_allowed_tools(esdk_m1_client()),
    list(httr2::response(status_code = 200, headers = c("Content-Type: application/json", "X-Verdifax-Allowed-Tools: "), body = charToRaw("{}")))
  )
  expect_identical(out, character(0))
})

# E-runs-08
test_that("E-runs-08: get_allowed_tools answered 401 or 403 stops and the header is not read", {
  for (status in c(401, 403)) {
    esdk_m1_capture(
      expect_error(verdifax_get_allowed_tools(esdk_m1_client()), class = paste0("httr2_http_", status)),
      list(esdk_m1_response("{\"error\":\"no\"}", status, headers = list("X-Verdifax-Allowed-Tools" = "verify_record")))
    )
  }
})

# E-runs-11
test_that("E-runs-11: list_runs sends a limit of 0, -1, 1.5 or 501 and the server decides", {
  sent <- esdk_m1_capture(for (limit in c(0, -1, 1.5, 501)) verdifax_list_runs(esdk_m1_client(), limit = limit),
    list(esdk_m1_response("{\"runs\":[]}")))
  expect_equal(vapply(sent, function(s) s$query$limit, character(1)), c("0", "-1", "1.5", "501"))
})

# E-runs-13
test_that("E-runs-13: list_runs with no runs gives what the server sent", {
  out <- NULL
  esdk_m1_capture(out <- verdifax_list_runs(esdk_m1_client()), list(esdk_m1_response("{\"ok\":true,\"total\":0,\"runs\":[]}")))
  expect_equal(out$runs, list())
  expect_equal(out$total, 0)
  esdk_m1_capture(out <- verdifax_list_runs(esdk_m1_client()), list(esdk_m1_response("{\"ok\":true}")))
  expect_null(out$runs)
})

# E-runs-15
test_that("E-runs-15: search_runs with no filters sends no query", {
  sent <- esdk_m1_capture(verdifax_search_runs(esdk_m1_client()), list(esdk_m1_response("{\"runs\":[]}")))
  expect_equal(sent[[1]]$path, "/runs/search")
  expect_length(sent[[1]]$query, 0)
})

# E-runs-16
test_that("E-runs-16: search_runs with an unreadable value stops with 400; with lenient it sends lenient=1", {
  sent <- esdk_m1_capture({
    expect_error(verdifax_search_runs(esdk_m1_client(), status = "bogus"), class = "httr2_http_400")
    verdifax_search_runs(esdk_m1_client(), status = "bogus", lenient = TRUE)
  }, list(esdk_m1_response("{\"error\":\"bad status\"}", 400), esdk_m1_response("{\"runs\":[]}")))
  expect_null(sent[[1]]$query$lenient)
  expect_equal(sent[[2]]$query$lenient, "1")
})

# E-runs-18
test_that("E-runs-18: get_run for another key's run stops with httr2_http_404", {
  esdk_m1_capture(
    expect_error(verdifax_get_run(esdk_m1_client(), 7), class = "httr2_http_404"),
    list(esdk_m1_response("{\"error\":\"run not found\"}", 404))
  )
})

# E-runs-21 (regression test: tests/testthat/test-case-list.R "case E-runs-21: a run id that is not finite is refused without a request")
test_that("E-runs-21: run_id Inf is refused without a request on routes using .run_path", {
  sent <- esdk_m1_capture({
    for (id in c(Inf, -Inf)) {
      expect_error(verdifax_get_run(esdk_m1_client(), id), "positive whole number")
      expect_error(verdifax_verify_run(esdk_m1_client(), id), "positive whole number")
      expect_error(verdifax_get_run_report(esdk_m1_client(), id), "positive whole number")
      expect_error(verdifax_list_deletion_receipts(esdk_m1_client(), id), "positive whole number")
    }
  })
  expect_length(sent, 0)
})

# E-runs-23
test_that("E-runs-23: verify_run on a stage error run gives ok TRUE, verified FALSE, a reason and no recomputed hash", {
  out <- NULL
  esdk_m1_capture(out <- verdifax_verify_run(esdk_m1_client(), 3),
    list(esdk_m1_response("{\"ok\":true,\"verified\":false,\"reason\":\"run ended in a stage error\"}")))
  expect_true(out$ok)
  expect_false(out$verified)
  expect_equal(out$reason, "run ended in a stage error")
  expect_null(out$recomputed_hash)
})

# E-runs-24
test_that("E-runs-24: verify_run 404 stops with httr2_http_404", {
  esdk_m1_capture(
    expect_error(verdifax_verify_run(esdk_m1_client(), 3), class = "httr2_http_404"),
    list(esdk_m1_response("{\"error\":\"run not found\"}", 404))
  )
})

# E-runs-34 (regression test: tests/testthat/test-case-list.R "case E-runs-34: a receipt keeps integers above 2^53 exactly and saves as the exact text")
test_that("E-runs-34: a deny receipt keeps an integer above 2^53 exactly", {
  text <- "{\"budget_limit\":9007199254740993,\"ratio\":0.5,\"small\":42}"
  out <- NULL
  esdk_m1_capture(out <- verdifax_get_deny_receipt(esdk_m1_client(), 5), list(esdk_m1_response(text)))
  expect_identical(out$budget_limit, "9007199254740993")
  expect_identical(attr(out, "verdifax_json"), text)
})

# E-runs-36
test_that("E-runs-36: the failure receipt of a run from before failure receipts stops with httr2_http_404", {
  sent <- esdk_m1_capture(
    expect_error(verdifax_get_failure_receipt(esdk_m1_client(), 4), class = "httr2_http_404"),
    list(esdk_m1_response("{\"error\":\"no failure receipt\"}", 404))
  )
  expect_equal(sent[[1]]$path, "/runs/4/failure-receipt")
})

# E-runs-41
test_that("E-runs-41: report.pdf with an unknown format and no fallback stops with 400", {
  sent <- esdk_m1_capture(
    expect_error(verdifax_download_audit_pdf(esdk_m1_client(), 5, format = "poster"), class = "httr2_http_400"),
    list(esdk_m1_response("{\"error\":\"format must be brief, auditor, legal or comprehensive\"}", 400))
  )
  expect_null(sent[[1]]$query$fallback)
  expect_equal(sent[[1]]$query$format, "poster")
})

# E-runs-47
test_that("E-runs-47: an audit PDF answer that is not a PDF (HTML) is returned as sent", {
  for (text in c("<html>sign in</html>")) {
    out <- NULL
    esdk_m1_capture(out <- verdifax_download_audit_pdf(esdk_m1_client(), 5), list(esdk_m1_response(text, type = "text/html")))
    expect_identical(out, charToRaw(text))
  }
})

# E-runs-49
test_that("E-runs-49: download_audit_pdf with ai_output_text and format NULL sends \"format\": null", {
  sent <- esdk_m1_capture(
    verdifax_download_audit_pdf(esdk_m1_client(), 5, format = NULL, ai_output_text = "answer"),
    list(esdk_m1_response("%PDF-1.7\n", type = "application/pdf"))
  )
  expect_equal(sent[[1]]$method, "POST")
  expect_match(sent[[1]]$json, "\"format\":null", fixed = TRUE)
})

# E-runs-51
test_that("E-runs-51: deletion receipts on a run with none give NULL or an empty list", {
  out <- "unset"
  esdk_m1_capture(out <- verdifax_list_deletion_receipts(esdk_m1_client(), 6), list(esdk_m1_response("{\"ok\":true}")))
  expect_null(out)
  esdk_m1_capture(out <- verdifax_list_deletion_receipts(esdk_m1_client(), 6), list(esdk_m1_response("{\"ok\":true,\"receipts\":[]}")))
  expect_length(out, 0)
})

# E-runs-53
test_that("E-runs-53: export_runs and export_runs_csv send job_id", {
  sent <- esdk_m1_capture({
    verdifax_export_runs(esdk_m1_client(), job_id = "job-1")
    verdifax_export_runs_csv(esdk_m1_client(), job_id = "job-1")
  }, list(
    esdk_m1_response("{\"runs\":[]}"),
    esdk_m1_response("run_id\n", type = "text/csv", headers = list("X-Verdifax-Total" = "0", "X-Verdifax-Truncated" = "false"))
  ))
  for (s in sent) expect_equal(s$query$job_id, "job-1")
})

# E-runs-54
test_that("E-runs-54: an export period holding more than 10,000 rows reports truncated TRUE", {
  out <- NULL
  esdk_m1_capture(out <- verdifax_export_runs(esdk_m1_client()),
    list(esdk_m1_response("{\"total\":10001,\"returned\":10000,\"truncated\":true,\"runs\":[]}")))
  expect_true(out$truncated)
})

# E-runs-55
test_that("E-runs-55: an export with a time the server cannot parse stops with 400", {
  sent <- esdk_m1_capture(
    expect_error(verdifax_export_runs(esdk_m1_client(), from = "yesterday"), class = "httr2_http_400"),
    list(esdk_m1_response("{\"error\":\"from: bad time\"}", 400))
  )
  expect_equal(sent[[1]]$query$from, "yesterday")
})

# E-runs-58
test_that("E-runs-58: export_runs_csv returns truncated TRUE", {
  out <- NULL
  esdk_m1_capture(out <- verdifax_export_runs_csv(esdk_m1_client()),
    list(esdk_m1_response("run_id\n1\n", type = "text/csv", headers = list("X-Verdifax-Total" = "10001", "X-Verdifax-Truncated" = "true"))))
  expect_true(out$truncated)
  expect_equal(out$total, 10001)
})
