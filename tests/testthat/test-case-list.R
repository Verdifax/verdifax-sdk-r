# Regression tests for the December 7, 2026 case list (group K, SDK items).
# Each test is named after its case ID. Requests are captured by a mock, so
# nothing reaches the network.

.k_program_id <- strrep("1", 64)
.k_registry_record_hash <- strrep("2", 64)
.k_hash_a <- strrep("a", 64)
.k_hash_c <- strrep("c", 64)
.k_hash_f <- strrep("f", 64)

k_client <- function(base_url = "http://mock.invalid", ...) {
  verdifax_client(base_url = base_url, api_key = "k", ...)
}

k_response <- function(text, status = 200, type = "application/json", headers = list()) {
  header_lines <- c(paste0("Content-Type: ", type), unlist(Map(function(n, v) paste0(n, ": ", v), names(headers), headers)))
  httr2::response(status_code = status, headers = header_lines, body = charToRaw(text))
}

# The exact JSON text a request puts on the wire, serialized with the options
# the request carries, as httr2 serializes it.
k_wire <- function(req) {
  body <- req$body
  if (is.null(body) || is.null(body$data)) {
    return(NULL)
  }
  as.character(do.call(jsonlite::toJSON, c(list(body$data), body$params)))
}

# Runs `code`, answers the requests with `replies` in turn, and returns each
# request's path and exact wire JSON.
k_capture <- function(code, replies = list(k_response("{\"ok\":true}"))) {
  sent <- list()
  mock <- function(req) {
    sent[[length(sent) + 1]] <<- list(
      path = httr2::url_parse(httr2::req_get_url(req))$path,
      json = k_wire(req)
    )
    replies[[min(length(sent), length(replies))]]
  }
  httr2::with_mocked_responses(mock, code)
  sent
}

k_attest <- function(client, payload, ...) {
  verdifax_attest(client, payload, .k_program_id, "r", .k_registry_record_hash, ...)
}

k_step <- function(job, step_id) {
  verdifax_job_step(
    job, step_id,
    payload = paste("payload", step_id),
    program_id = .k_program_id,
    route_id = "r",
    registry_record_hash = .k_registry_record_hash
  )
}

k_record <- function(hash) {
  k_response(sprintf("{\"ok\":true,\"run_id\":1,\"record_hash\":\"%s\"}", hash))
}

test_that("case C-jobsdk-06: a failed step's failure receipt is not the job's last step", {
  job <- verdifax_job(k_client(), "j")
  failed <- k_response(sprintf(
    "{\"ok\":false,\"run_id\":9,\"error\":\"complete-record anchor could not be made\",\"error_stage\":\"BUNDLE_ANCHOR\",\"record_hash\":\"%s\"}",
    .k_hash_f
  ), status = 422)
  sent <- k_capture({
    k_step(job, "read")
    expect_error(k_step(job, "score"), class = "httr2_http_422")
    k_step(job, "decide")
  }, list(k_record(.k_hash_a), failed, k_record(.k_hash_c)))
  third <- jsonlite::fromJSON(sent[[3]]$json, simplifyVector = FALSE)
  expect_equal(unlist(third$job$previous_record_hashes), .k_hash_a)
  expect_equal(names(job$record_hashes), c("read", "decide"))
  expect_false("score" %in% names(job$signed_requests))
})

test_that("case C-jobsdk-06: a sealed deny or halt step is still recorded", {
  # Each stage's 422 carries its sealed receipt, as the server sends it.
  receipts <- c(PEPG = "deny_receipt", CCV = "ccv_halt_receipt", MACC = "macc_halt_receipt",
                AIVP_T4 = "aivp_t4_halt_receipt", PEPG_ADMISSION = "attestation_gap_receipt")
  for (stage in names(receipts)) {
    job <- verdifax_job(k_client(), "j")
    denied <- k_response(sprintf(
      "{\"ok\":false,\"run_id\":2,\"error\":\"refused\",\"error_stage\":\"%s\",\"record_hash\":\"%s\",\"%s\":{\"envelope_id\":\"env-1\",\"hash\":\"%s\"}}",
      stage, .k_hash_f, receipts[[stage]], .k_hash_f
    ), status = 422)
    sent <- k_capture({
      k_step(job, "read")
      expect_error(k_step(job, "score"), class = "httr2_http_422")
      k_step(job, "decide")
    }, list(k_record(.k_hash_a), denied, k_record(.k_hash_c)))
    third <- jsonlite::fromJSON(sent[[3]]$json, simplifyVector = FALSE)
    expect_equal(unlist(third$job$previous_record_hashes), .k_hash_f)
    expect_equal(unname(job$record_hashes[["score"]]), .k_hash_f)
  }
})

test_that("case E-rt-14: a GET waits at least Retry-After and stops at once past 60 seconds", {
  client <- k_client(retry_base_delay = 0)
  policies <- verdifax:::.build_request(client, "/health", NULL, method = "GET")$policies
  wait_one <- k_response("{\"error\":\"rate limit\"}", 429, headers = list("Retry-After" = "1"))
  expect_gte(policies$retry_after(wait_one), 1)
  expect_true(policies$retry_is_transient(wait_one))
  at_limit <- k_response("{\"error\":\"rate limit\"}", 429, headers = list("Retry-After" = "60"))
  expect_true(policies$retry_is_transient(at_limit))
  expect_gte(policies$retry_after(at_limit), 60)
  too_long <- k_response("{\"error\":\"rate limit\"}", 429, headers = list("Retry-After" = "61"))
  expect_false(policies$retry_is_transient(too_long))
  # A missing or unreadable header keeps the normal backoff.
  for (value in list(NULL, "Wed, 21 Oct 2026 07:28:00 GMT", "soon")) {
    headers <- if (is.null(value)) list() else list("Retry-After" = value)
    plain <- k_response("{\"error\":\"down\"}", 503, headers = headers)
    expect_true(policies$retry_is_transient(plain))
    expect_true(is.na(policies$retry_after(plain)))
  }
})

test_that("case E-par-09: a negative retry_base_delay is refused when the client is built", {
  expect_error(verdifax_client(base_url = "http://mock.invalid", retry_base_delay = -1), "retry_base_delay")
  expect_error(verdifax_client(base_url = "http://mock.invalid", retry_base_delay = NaN), "retry_base_delay")
  expect_error(verdifax_client(base_url = "http://mock.invalid", retry_base_delay = NA), "retry_base_delay")
  expect_equal(verdifax_client(base_url = "http://mock.invalid", retry_base_delay = 0)$retry_base_delay, 0)
})

test_that("case E-par-02: a base URL's path prefix is kept on every route", {
  sent <- k_capture({
    verdifax_health(k_client("http://mock.invalid/verdifax"))
    verdifax_get_run(k_client("http://mock.invalid/verdifax/"), 7)
    verdifax_health(k_client("http://mock.invalid"))
  })
  expect_equal(sent[[1]]$path, "/verdifax/health")
  expect_equal(sent[[2]]$path, "/verdifax/runs/7")
  expect_equal(sent[[3]]$path, "/health")
})

test_that("case E-exec-08: a binary payload is sent as unwrapped base64, as the other SDKs send it", {
  bytes <- as.raw(c(0xff, 0xfe, 0:99))
  sent <- k_capture(k_attest(k_client(), bytes), list(k_record(.k_hash_a)))
  body <- jsonlite::fromJSON(sent[[1]]$json, simplifyVector = FALSE)
  # base64.b64encode of the same bytes in Python.
  expect_equal(
    body[["payload"]],
    "//4AAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJj"
  )
  # The hash the server computes over that payload string.
  expect_equal(
    verdifax:::.payload_hash(body),
    paste(as.character(openssl::sha256(charToRaw(body[["payload"]]))), collapse = "")
  )
})

test_that("case E-exec-09: UTF-8 bytes holding a zero byte are sent as payload_text", {
  bytes <- as.raw(c(0x68, 0x69, 0x00, 0x21))
  sent <- k_capture(k_attest(k_client(), bytes), list(k_record(.k_hash_a)))
  expect_match(sent[[1]]$json, "\"payload_text\":\"hi\\u0000!\"", fixed = TRUE)
  expect_false(grepl("\"payload\":", sent[[1]]$json, fixed = TRUE))
  # The payload hash is over the exact bytes, as the server hashes them.
  expected <- paste(as.character(openssl::sha256(bytes)), collapse = "")
  expect_equal(verdifax:::.text_payload_hash(sent[[1]]$json), expected)
  # Bytes that are not UTF-8 still go as base64.
  sent <- k_capture(k_attest(k_client(), as.raw(c(0x68, 0x00, 0xff))), list(k_record(.k_hash_a)))
  expect_match(sent[[1]]$json, "\"payload\":\"aAD/\"", fixed = TRUE)
})

test_that("case E-exec-25: an empty block is sent as a JSON object", {
  sent <- k_capture({
    k_attest(k_client(), "p",
      request_substance = list(), authorization_chain = list(),
      regulatory_scaffolding = list(), causal_graph = list()
    )
    k_attest(k_client(), "p", policy_context = list(data_quality = list()))
  }, list(k_record(.k_hash_a)))
  for (name in c("request_substance", "authorization_chain", "regulatory_scaffolding", "causal_graph")) {
    expect_match(sent[[1]]$json, paste0("\"", name, "\":{}"), fixed = TRUE)
  }
  expect_match(sent[[2]]$json, "\"policy_context\":{\"data_quality\":{}}", fixed = TRUE)
})

test_that("case E-batch-14: a batch row with payload and payload_text is refused before sending", {
  # E-batch-14 allows "send one payload_text or refuse"; since E-mpar-11 every
  # path refuses a request holding both, so the server's choice never drops one.
  row <- list(
    payload = "from payload", payload_text = "from payload_text",
    program_id = .k_program_id, route_id = "r", registry_record_hash = .k_registry_record_hash
  )
  sent <- k_capture(
    expect_error(verdifax_execute_batch(k_client(), list(row)), "both payload and payload_text",
                 class = "verdifax_validation_error"),
    list(k_response("{\"results\":[{\"index\":0,\"ok\":true}]}"))
  )
  expect_length(sent, 0)
})

test_that("case E-runs-21: a run id that is not finite is refused without a request", {
  sent <- k_capture({
    for (id in list(Inf, -Inf, NaN)) {
      expect_error(verdifax_get_run(k_client(), id), "run_id")
      expect_error(verdifax_verify_run(k_client(), id), "run_id")
      expect_error(verdifax_get_allow_token(k_client(), id), "run_id")
    }
  })
  expect_length(sent, 0)
})

test_that("case E-s0-06: a missing section 0 field is refused", {
  P <- .k_program_id
  R <- .k_registry_record_hash
  expect_error(verdifax_dse_dispatch_hash(NULL, "seq-1", P, R), "envelope_id")
  expect_error(verdifax_dse_dispatch_hash("env-1", NULL, P, R), "sequence_id")
  expect_error(verdifax_dse_dispatch_hash(NA_character_, "seq-1", P, R), "envelope_id")
  expect_error(verdifax_dse_dispatch_hash(5, "seq-1", P, R), "envelope_id")
  expect_error(verdifax_dse_dispatch_hash(c("a", "b"), "seq-1", P, R), "envelope_id")
  expect_error(verdifax_dcae_closure_hash(P, P, NULL, P, "PASSED"), "envelope_id")
  expect_error(verdifax_dcae_closure_hash(P, P, "env-1", P, NULL), "formal_verifier_status")
  expect_error(verdifax_cres_receipt_hash(NULL, "a.b", "2026-01-01T00:00:00Z", "actor", P, "ref"), "envelope_id")
  expect_error(verdifax_cres_receipt_hash("env-1", "a.b", "2026-01-01T00:00:00Z", "actor", P, NULL), "dsar_reference")
  # An empty string is still a field, as in the other SDKs.
  expect_equal(
    verdifax_dse_dispatch_hash("", "seq-1", P, R),
    verdifax:::.sha256_hex(paste("dse.tcu.dispatch.v1", "", "seq-1", P, R, sep = "."))
  )
})

test_that("case E-pend-09: a run id above 2147483647 is kept exactly", {
  events <- list(
    list(id = 1, data = list(kind = "run.sealed", entry = list(run_id = 3000000000, signoff_required = TRUE))),
    list(id = 2, data = list(kind = "run.sealed", entry = list(run_id = 7L, signoff_required = TRUE)))
  )
  expect_no_warning(pending <- verdifax_pending_signoffs(events))
  expect_false(anyNA(pending))
  expect_equal(pending, c(3000000000, 7))
  # Ids that fit keep today's integer type.
  small <- verdifax_pending_signoffs(events[2])
  expect_identical(small, 7L)
})

test_that("case E-env-07: 64-bit Windows R reports its platform as windows/amd64", {
  platform_for <- function(sysname, machine) {
    f <- verdifax_capture_environment
    e <- new.env(parent = environment(f))
    e$Sys.info <- function() c(sysname = sysname, release = "r", version = "v", nodename = "n",
      machine = machine, login = "u", user = "u", effective_user = "u")
    environment(f) <- e
    f(include_dependencies = FALSE, include_git = FALSE, include_container = FALSE)$platform
  }
  expect_equal(platform_for("Windows", "x86-64"), "windows/amd64")
  expect_equal(platform_for("Windows", "x86_64"), "windows/amd64")
  expect_equal(platform_for("Linux", "x86_64"), "linux/amd64")
  expect_equal(platform_for("Linux", "aarch64"), "linux/arm64")
  expect_equal(platform_for("Darwin", "arm64"), "darwin/arm64")
  expect_equal(platform_for("Windows", "x86"), "windows/386")
})

test_that("case E-rsp-02: a 2xx answer that is not JSON stops with the SDK's own error", {
  html <- k_response("<html><body>Sign in to the Wi-Fi</body></html>", type = "text/html")
  k_capture(
    expect_error(verdifax_health(k_client()), class = "verdifax_response_error"),
    list(html)
  )
  k_capture(
    expect_error(verdifax_get_run(k_client(), 7), "could not be read as JSON"),
    list(html)
  )
})

test_that("case E-runs-34: a receipt keeps integers above 2^53 exactly and saves as the exact text", {
  sent_text <- paste0(
    "{\"budget_limit\":9007199254740993,\"consumed_at_halt\":9007199254740995,",
    "\"envelope_id\":\"env-1\",\"nested\":{\"n\":[-9007199254740993,1]},",
    "\"edge\":9007199254740992,\"wide\":18446744073709551615,\"ratio\":0.5,\"small\":42}"
  )
  getters <- list(
    verdifax_get_allow_token, verdifax_get_deny_receipt, verdifax_get_ccv_halt_receipt,
    verdifax_get_macc_halt_receipt, verdifax_get_aivp_t4_halt_receipt,
    verdifax_get_attestation_gap_receipt, verdifax_get_ces_audit_record
  )
  for (getter in getters) {
    receipt <- NULL
    k_capture(receipt <- getter(k_client(), 7), list(k_response(sent_text)))
    # Values above 2^53 in size keep their exact digits.
    expect_identical(receipt$budget_limit, "9007199254740993")
    expect_identical(receipt$consumed_at_halt, "9007199254740995")
    expect_identical(receipt$nested$n[[1]], "-9007199254740993")
    expect_identical(receipt$wide, "18446744073709551615")
    # Every number a double holds exactly is numeric, as before.
    expect_identical(receipt$small, 42L)
    expect_identical(receipt$ratio, 0.5)
    expect_identical(receipt$nested$n[[2]], 1L)
    expect_true(is.numeric(receipt$edge))
    expect_identical(receipt$envelope_id, "env-1")
    # Saving the attached text reproduces the server's exact bytes.
    path <- tempfile(fileext = ".json")
    writeLines(attr(receipt, "verdifax_json"), path, sep = "")
    expect_identical(readBin(path, "raw", file.size(path)), charToRaw(sent_text))
    unlink(path)
  }
})
