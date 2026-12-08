# Case list group e_sdk: findings of the test phase that are now fixed.
# Each test first ran, skipped, in a caselist open file, failed there, and
# moved here with its fix.

test_that("E-path-03: a share token of dots is refused before anything is sent", {
  client <- verdifax_client(base_url = "http://127.0.0.1:9", max_retries = 0)
  sent <- 0L
  mock <- function(req) {
    sent <<- sent + 1L
    httr2::response(status_code = 200, headers = list(`Content-Type` = "application/json"), body = charToRaw("{}"))
  }
  httr2::with_mocked_responses(mock, {
    for (token in c(".", "..")) {
      expect_error(verdifax_get_public_bundle_by_token(client, token), "token cannot be . or ..", fixed = TRUE)
      expect_error(verdifax_get_public_receipt_by_token(client, token), "token cannot be . or ..", fixed = TRUE)
      expect_error(verdifax_get_public_signoff_by_token(client, token), "token cannot be . or ..", fixed = TRUE)
      expect_error(verdifax_download_public_audit_pdf(client, token, "brief"), "token cannot be . or ..", fixed = TRUE)
    }
  })
  expect_identical(sent, 0L)
})

# ── Helpers for the tests below (each test file has its own environment) ────

.esdk_fx_p <- strrep("a", 64)
.esdk_fx_ok <- "{\"ok\":true,\"run_id\":1,\"record_hash\":\"1111111111111111111111111111111111111111111111111111111111111111\"}"

esdk_fx_client <- function(...) {
  verdifax_client(base_url = "http://mock.invalid", api_key = "k", max_retries = 0, retry_base_delay = 0, ...)
}

esdk_fx_response <- function(text, status = 200, type = "application/json") {
  httr2::response(status_code = status, headers = paste0("Content-Type: ", type), body = charToRaw(text))
}

# Runs `code` with every request answered by `reply`; returns the result or
# error, and the requests that reached the mock.
esdk_fx_run <- function(code, reply = esdk_fx_response(.esdk_fx_ok)) {
  sent <- list()
  mock <- function(req) {
    sent[[length(sent) + 1]] <<- req
    if (is.function(reply)) reply(req) else reply
  }
  result <- NULL
  error <- NULL
  tryCatch(result <- httr2::with_mocked_responses(mock, code), error = function(e) error <<- e)
  list(result = result, error = error, sent = sent)
}

esdk_fx_without_env <- function(code) {
  withr::local_envvar(VERDIFAX_BASE_URL = NA, VERDIFAX_API_URL = NA, VERDIFAX_API_KEY = NA,
                      VERDIFAX_TIMEOUT_MS = NA, VERDIFAX_USER_AGENT = NA, VERDIFAX_MAX_RETRIES = NA)
  code
}

# ── SDK transport ───────────────────────────────────────────────────────────

test_that("E-tx-04: a base URL with no scheme is the SDK's connection error and nothing is sent", {
  client <- verdifax_client(base_url = "api.verdifax.com", retry_base_delay = 0.001)
  got <- esdk_fx_run(verdifax_health(client))
  expect_s3_class(got$error, "httr2_failure")
  expect_match(conditionMessage(got$error), "does not start with http:// or https://", fixed = TRUE)
  expect_length(got$sent, 0)
})

test_that("E-rsp-03: an empty 2xx body is one clear answer (the SDK's own error)", {
  got <- esdk_fx_run(verdifax_health(esdk_fx_client()), esdk_fx_response(""))
  expect_s3_class(got$error, "verdifax_response_error")
  expect_equal(got$error$status, 200)
  expect_match(conditionMessage(got$error), "empty", fixed = TRUE)
})

test_that("E-par-03: an empty base URL falls back to VERDIFAX_BASE_URL before production", {
  esdk_fx_without_env({
    withr::local_envvar(VERDIFAX_BASE_URL = "http://env.invalid")
    expect_equal(verdifax_client(base_url = "")$base_url, "http://env.invalid")
  })
  esdk_fx_without_env(expect_equal(verdifax_client(base_url = "")$base_url, "https://api.verdifax.com"))
})

test_that("E-par-11: timeout 0 means the default 90 seconds, as in Go, and calls work", {
  client <- verdifax_client(base_url = "http://mock.invalid", timeout = 0)
  expect_equal(client$timeout, 90)
  got <- esdk_fx_run(verdifax_health(client), esdk_fx_response("{\"status\":\"ok\"}"))
  expect_null(got$error)
  expect_length(got$sent, 1)
  esdk_fx_without_env({
    withr::local_envvar(VERDIFAX_TIMEOUT_MS = "0")
    expect_equal(verdifax_from_env()$timeout, 90)
  })
})

test_that("E-par-14: verdifax_from_env takes explicit overrides that beat the environment", {
  esdk_fx_without_env({
    withr::local_envvar(VERDIFAX_BASE_URL = "http://env.invalid", VERDIFAX_API_KEY = "env-key",
                        VERDIFAX_TIMEOUT_MS = "5000")
    client <- verdifax_from_env(base_url = "http://arg.invalid", api_key = "arg-key", timeout = 7)
    expect_equal(client$base_url, "http://arg.invalid")
    expect_equal(client$api_key, "arg-key")
    expect_equal(client$timeout, 7)
    plain <- verdifax_from_env()
    expect_equal(plain$base_url, "http://env.invalid")
    expect_equal(plain$api_key, "env-key")
    expect_equal(plain$timeout, 5)
  })
})

test_that("E-par-17: an error body with message or detail but no error carries that text", {
  client <- esdk_fx_client()
  for (case in list(c("message", "from message"), c("detail", "from detail"))) {
    got <- esdk_fx_run(verdifax_get_run(client, 7),
                       esdk_fx_response(sprintf("{\"%s\":\"%s\"}", case[1], case[2]), 400))
    expect_s3_class(got$error, "httr2_http_400")
    expect_match(conditionMessage(got$error), case[2], fixed = TRUE)
  }
  got <- esdk_fx_run(verdifax_get_run(client, 7),
                     esdk_fx_response("{\"error\":\"from error\",\"message\":\"not this\"}", 400))
  expect_match(conditionMessage(got$error), "from error", fixed = TRUE)
  expect_false(grepl("not this", conditionMessage(got$error), fixed = TRUE))
})

test_that("E-par-19: user_agent \"\" sends the default User-Agent", {
  got <- esdk_fx_run(verdifax_health(esdk_fx_client(user_agent = "")), esdk_fx_response("{\"status\":\"ok\"}"))
  expect_match(got$sent[[1]]$headers[["User-Agent"]], "^verdifax-r/")
})

test_that("E-par-22: a client-side validation error has its own condition class", {
  client <- esdk_fx_client()
  got <- esdk_fx_run(verdifax_get_run(client, 1.5))
  expect_s3_class(got$error, "verdifax_validation_error")
  expect_s3_class(got$error, "error")
  expect_length(got$sent, 0)
  expect_error(verdifax_validate_hex64("nothex", "program_id"), "program_id must be 64 lowercase hex characters",
               class = "verdifax_validation_error")
  # A server's answer that fails a check is not a validation error.
  got <- esdk_fx_run(verdifax_get_run_report(client, 3), esdk_fx_response("{\"ok\":true}"))
  expect_false(inherits(got$error, "verdifax_validation_error"))
})

# ── SDK methods ─────────────────────────────────────────────────────────────

test_that("E-exec-10: an empty payload with no payload_text is refused before sending", {
  for (payload in list("", raw(0))) {
    got <- esdk_fx_run(verdifax_attest(esdk_fx_client(), payload, .esdk_fx_p, "r", .esdk_fx_p))
    expect_s3_class(got$error, "verdifax_validation_error")
    expect_match(conditionMessage(got$error), "payload", fixed = TRUE)
    expect_length(got$sent, 0)
  }
})

test_that("E-exec-15: ai_output_text NA or a length 2 vector is refused with a clear message", {
  for (text in list(NA_character_, c("a", "b"))) {
    got <- esdk_fx_run(verdifax_attest(esdk_fx_client(), "p", .esdk_fx_p, "r", .esdk_fx_p, ai_output_text = text))
    expect_s3_class(got$error, "verdifax_validation_error")
    expect_match(conditionMessage(got$error), "ai_output_text", fixed = TRUE)
    expect_length(got$sent, 0)
  }
})

test_that("E-exec-54: govern that is not TRUE or FALSE is refused before sending", {
  for (govern in list("yes", "false", NA, c(TRUE, TRUE), 1)) {
    got <- esdk_fx_run(verdifax_attest_claude_response(esdk_fx_client(), "p", "answer", .esdk_fx_p, "r",
                                                       .esdk_fx_p, govern = govern))
    expect_match(conditionMessage(got$error), "govern", fixed = TRUE)
    expect_length(got$sent, 0)
  }
})

test_that("E-batch-11: a batch answer with fewer results than rows, or out of order, is reported", {
  row <- list(payload = "p", program_id = .esdk_fx_p, route_id = "r", registry_record_hash = .esdk_fx_p)
  for (case in list(
    list(rows = 3, answer = "{\"ok\":true,\"results\":[{\"index\":0,\"ok\":true}]}"),
    list(rows = 2, answer = "{\"ok\":true,\"results\":[{\"index\":1,\"ok\":true},{\"index\":0,\"ok\":true}]}"),
    list(rows = 1, answer = "{\"ok\":true,\"results\":[null]}"),
    list(rows = 1, answer = "{\"ok\":true}")
  )) {
    got <- esdk_fx_run(verdifax_execute_batch(esdk_fx_client(), rep(list(row), case$rows)), esdk_fx_response(case$answer))
    expect_match(conditionMessage(got$error), "batch answer", fixed = TRUE, info = case$answer)
  }
  good <- esdk_fx_run(verdifax_execute_batch(esdk_fx_client(), list(row, row)),
                      esdk_fx_response("{\"ok\":true,\"results\":[{\"index\":0,\"ok\":true},{\"index\":1,\"ok\":false}]}"))
  expect_null(good$error)
  expect_length(good$result$results, 2)
})

test_that("E-runs-38: a report answer with no report key is a clear error", {
  got <- esdk_fx_run(verdifax_get_run_report(esdk_fx_client(), 3), esdk_fx_response("{\"ok\":true}"))
  expect_match(conditionMessage(got$error), "no report object", fixed = TRUE)
  got <- esdk_fx_run(verdifax_get_run_report(esdk_fx_client(), 3), esdk_fx_response("{\"ok\":true,\"report\":{\"a\":1}}"))
  expect_equal(got$result, list(a = 1))
})

test_that("E-runs-47: an empty 2xx audit PDF answer is returned as sent (empty bytes)", {
  got <- esdk_fx_run(verdifax_download_audit_pdf(esdk_fx_client(), 5), esdk_fx_response("", type = "text/html"))
  expect_null(got$error)
  expect_identical(got$result, raw(0))
})

test_that("case E-sum-06: a summary head with chain account-0 or account-01 is refused", {
  for (account in c("account-0", "account-01")) {
    head <- sprintf(
      "{\"format\":\"verdifax.feed-head.v1\",\"account\":\"%s\",\"sequence\":4,\"head_hash\":\"%s\",\"head_statement_hash\":\"%s\",\"stated_at\":\"2026-12-01T00:00:00Z\"}",
      account, strrep("d", 64), strrep("e", 64)
    )
    got <- esdk_fx_run(verdifax_get_summary_head(esdk_fx_client(), 3), esdk_fx_response(head))
    expect_false(is.null(got$error), info = account)
  }
  head <- sprintf(
    "{\"format\":\"verdifax.feed-head.v1\",\"account\":\"account-10\",\"sequence\":4,\"head_hash\":\"%s\",\"head_statement_hash\":\"%s\",\"stated_at\":\"2026-12-01T00:00:00Z\"}",
    strrep("d", 64), strrep("e", 64)
  )
  expect_null(esdk_fx_run(verdifax_get_summary_head(esdk_fx_client(), 3), esdk_fx_response(head))$error)
})

test_that("case E-adm-19: an admin_erase answer with no deletion_receipt is a clear error", {
  got <- esdk_fx_run(verdifax_admin_erase(esdk_fx_client(), 42, "payload", strrep("c", 64)), esdk_fx_response("{\"ok\":true}"))
  expect_match(conditionMessage(got$error), "deletion_receipt", fixed = TRUE)
})

test_that("case E-pol-03: R refuses an empty policy document before sending", {
  got <- esdk_fx_run(verdifax_upload_policy(esdk_fx_client(), ""), esdk_fx_response("{\"ok\":true}"))
  expect_s3_class(got$error, "verdifax_validation_error")
  expect_length(got$sent, 0)
})

test_that("case E-acct-16: R refuses a blank account key name before sending", {
  for (name in c("   ", "")) {
    got <- esdk_fx_run(verdifax_create_account_key(esdk_fx_client(), name), esdk_fx_response("{\"ok\":true,\"id\":3}"))
    expect_s3_class(got$error, "verdifax_validation_error")
    expect_length(got$sent, 0)
  }
})

test_that("E-mpar-11: a batch row holding both payload and payload_text is refused before sending", {
  for (payload in list("from payload", as.raw(c(0xff, 0xfe)))) {
    row <- list(payload = payload, payload_text = "beside", program_id = .esdk_fx_p, route_id = "r",
                registry_record_hash = .esdk_fx_p)
    got <- esdk_fx_run(verdifax_execute_batch(esdk_fx_client(), list(row)))
    expect_s3_class(got$error, "verdifax_validation_error")
    expect_match(conditionMessage(got$error), "both payload and payload_text", fixed = TRUE)
    expect_length(got$sent, 0)
  }
})

# ── SDK helpers ─────────────────────────────────────────────────────────────

esdk_fx_page <- function(sequence) {
  sprintf("{\"events\":[{\"id\":\"account-7/%d\",\"data\":{\"kind\":\"run.refused\",\"sequence\":%d,\"event_hash\":\"%s\",\"entry\":{}}}],\"next_after\":%d,\"newest\":%d}",
          sequence, sequence, strrep("f", 64), sequence, sequence)
}

for (esdk_fx_id in c("E-feed-10", "E-hpar-12")) {
  test_that(paste0(esdk_fx_id, ": after_event_hash \"\" is read as none (R)"), {
    got <- esdk_fx_run(verdifax_follow_signals(esdk_fx_client(), function(event) FALSE, after = 3, wait = 1,
                                               after_event_hash = ""),
                       esdk_fx_response(esdk_fx_page(4)))
    expect_null(got$error)
    expect_equal(as.vector(got$result), 4)
  })
}

test_that("E-hpar-14: a page head that is not a feed head is refused, as Python checks it (R)", {
  page <- list(events = list(), next_after = 0, newest = 0, head = list(format = "nope"))
  expect_error(verdifax:::.check_signals_page(page, 0), "head")
  good <- list(format = "verdifax.feed-head.v1", account = "account-7", sequence = 4,
               head_hash = strrep("d", 64), head_statement_hash = strrep("e", 64),
               stated_at = "2026-12-01T00:00:00Z", anchor = list(log_index = 1))
  bad <- list(
    good[setdiff(names(good), "format")],
    replace(good, "account", list("account-0")),
    replace(good, "sequence", list(0)),
    replace(good, "head_hash", list("zz")),
    replace(good, "head_statement_hash", list(strrep("E", 64))),
    replace(good, "stated_at", list("")),
    replace(good, "anchor", list("x"))
  )
  for (head in bad) {
    expect_error(verdifax:::.check_signals_page(list(events = list(), next_after = 0, newest = 4, head = head), 0),
                 "head")
  }
  expect_true(verdifax:::.check_signals_page(list(events = list(), next_after = 0, newest = 4, head = good), 0))
  expect_true(verdifax:::.check_signals_page(list(events = list(), next_after = 0, newest = 0), 0))
  # verdifax_get_signals reads the head the same way.
  page_text <- "{\"events\":[],\"next_after\":0,\"newest\":4,\"head\":{\"format\":\"nope\"}}"
  got <- esdk_fx_run(verdifax_get_signals(esdk_fx_client()), esdk_fx_response(page_text))
  expect_match(conditionMessage(got$error), "verdifax.feed-head.v1", fixed = TRUE)
})

test_that("E-hpar-23: seeds with mixed-case or non-ASCII names are in byte order in any locale (R)", {
  withr::local_collate("en_US.UTF-8")
  ctx <- verdifax_capture_environment(list(b = 1, B = 2, a = 3), include_dependencies = FALSE,
                                      include_git = FALSE, include_container = FALSE)
  expect_equal(ctx$random_seeds, c("B=2", "a=3", "b=1"))
})

test_that("E-job-14: an R step with an empty record_hash falls back to the manifest hash", {
  manifest <- strrep("9", 64)
  job <- verdifax_job(esdk_fx_client(), "loan-1")
  got <- esdk_fx_run(
    verdifax_job_step(job, "one", payload = "p", program_id = strrep("a", 64), route_id = "route",
                      registry_record_hash = strrep("b", 64)),
    esdk_fx_response(sprintf("{\"ok\":true,\"record_hash\":\"\",\"manifest_hash\":\"%s\"}", manifest))
  )
  expect_null(got$error)
  expect_equal(job$record_hashes, c(one = manifest))
})

test_that("E-hpar-02: policy activation refuses an empty chain_id, as Go does (R)", {
  expect_error(verdifax_policy_activation_preimage("", strrep("a", 64), strrep("0", 64), "t", "n"), "chain_id",
               class = "verdifax_validation_error")
})

test_that("E-sign-11: verdifax_sign_request refuses a request with no program_id, naming it", {
  body <- list(payload_text = "p", route_id = "r", registry_record_hash = strrep("b", 64))
  for (request in list(body, c(body, list(program_id = "")))) {
    expect_error(verdifax_sign_request(as.raw(rep(1L, 32)), request), "program_id",
                 class = "verdifax_validation_error")
  }
})

# ── Robert's decisions of December 8, 2026 ──────────────────────────────────

test_that("E-par-06: an authenticated call with no key is sent and the server's 401 is raised, as R documents", {
  esdk_fx_without_env({
    client <- verdifax_client(base_url = "http://mock.invalid", max_retries = 0)
    got <- esdk_fx_run(verdifax_get_stats(client), esdk_fx_response("{\"error\":\"missing key\"}", 401))
    expect_s3_class(got$error, "httr2_http_401")
    expect_length(got$sent, 1)
    expect_null(httr2::req_get_headers(got$sent[[1]], redacted = "reveal")[["X-Verdifax-Key"]])
  })
})

# A delivery signed for `stamp`, with the shared test secret.
.esdk_fx_secret <- paste0("whsec_", jsonlite::base64_enc(charToRaw(strrep("k", 32))))
.esdk_fx_now <- 1765000000

esdk_fx_mac <- function(stamp, id = "msg_1", body = "{\"id\":\"msg_1\"}", secret = .esdk_fx_secret) {
  encoded <- substring(secret, 7)
  encoded <- paste0(encoded, strrep("=", (4 - nchar(encoded) %% 4) %% 4))
  key <- jsonlite::base64_dec(encoded)
  paste0("v1,", jsonlite::base64_enc(as.raw(openssl::sha256(charToRaw(paste0(id, ".", stamp, ".", body)), key = key))))
}

esdk_fx_delivery <- function(stamp = "1765000000", id = "msg_1", body = "{\"id\":\"msg_1\"}", secret = .esdk_fx_secret) {
  list(`webhook-id` = id, `webhook-timestamp` = stamp, `webhook-signature` = esdk_fx_mac(stamp, id, body, secret))
}

test_that("E-hpar-06: webhook-id given twice with the same value is accepted, two values refused (R)", {
  body <- "{\"id\":\"msg_1\"}"
  h <- c(esdk_fx_delivery(), list(`Webhook-Id` = "msg_1"))
  expect_equal(verdifax_verify_webhook(h, body, .esdk_fx_secret, now = .esdk_fx_now)$id, "msg_1")
  h <- c(esdk_fx_delivery(), list(`webhook-id` = "msg_2"))
  expect_error(verdifax_verify_webhook(h, body, .esdk_fx_secret, now = .esdk_fx_now), "two values",
               class = "verdifax_webhook_error")
  h <- c(esdk_fx_delivery(), list(`webhook-timestamp` = "1765000000"))
  expect_equal(verdifax_verify_webhook(h, body, .esdk_fx_secret, now = .esdk_fx_now)$id, "msg_1")
  h <- c(esdk_fx_delivery(), list(`webhook-timestamp` = "1765000001"))
  expect_error(verdifax_verify_webhook(h, body, .esdk_fx_secret, now = .esdk_fx_now), "two values",
               class = "verdifax_webhook_error")
})

test_that("E-hpar-07: webhook-signature given as two header lines is joined with a space (R)", {
  body <- "{\"id\":\"msg_1\"}"
  wrong <- paste0("v1,", jsonlite::base64_enc(as.raw(rep(0, 32))))
  right <- esdk_fx_mac("1765000000")
  base <- list(`webhook-id` = "msg_1", `webhook-timestamp` = "1765000000")
  for (lines in list(c(wrong, right), c(right, wrong), c(right, right))) {
    h <- c(base, list(`webhook-signature` = lines[[1]], `Webhook-Signature` = lines[[2]]))
    expect_equal(verdifax_verify_webhook(h, body, .esdk_fx_secret, now = .esdk_fx_now)$id, "msg_1")
  }
  h <- c(base, list(`webhook-signature` = wrong, `webhook-signature` = wrong))
  expect_error(verdifax_verify_webhook(h, body, .esdk_fx_secret, now = .esdk_fx_now), "no v1 signature",
               class = "verdifax_webhook_error")
})

test_that("E-hpar-08: a webhook timestamp with leading zeros past 15 digits is read as its number (R)", {
  body <- "{\"id\":\"msg_1\"}"
  stamp <- paste0("000000", "1765000000")
  expect_equal(verdifax_verify_webhook(esdk_fx_delivery(stamp), body, .esdk_fx_secret, now = .esdk_fx_now)$id, "msg_1")
  long <- paste0(strrep("0", 40), "1765000000")
  expect_equal(verdifax_verify_webhook(esdk_fx_delivery(long), body, .esdk_fx_secret, now = .esdk_fx_now)$id, "msg_1")
  # Still checked against the tolerance.
  late <- paste0("000000", "1765000301")
  expect_error(verdifax_verify_webhook(esdk_fx_delivery(late), body, .esdk_fx_secret, now = .esdk_fx_now), "seconds from now",
               class = "verdifax_webhook_error")
  # The largest signed 64-bit value is a number (far from now); one more is refused.
  expect_error(verdifax_verify_webhook(esdk_fx_delivery("9223372036854775807"), body, .esdk_fx_secret, now = .esdk_fx_now),
               "seconds from now", class = "verdifax_webhook_error")
  for (bad in c("9223372036854775808", "0009223372036854775808", "99999999999999999999", "-1765000000", "1765000000.0")) {
    expect_error(verdifax_verify_webhook(esdk_fx_delivery(bad), body, .esdk_fx_secret, now = .esdk_fx_now), "whole seconds",
                 class = "verdifax_webhook_error")
  }
})

test_that("E-hpar-09: a webhook secret without base64 padding is accepted (R)", {
  body <- "{\"id\":\"msg_1\"}"
  for (n in c(31, 32)) {
    padded <- paste0("whsec_", jsonlite::base64_enc(charToRaw(strrep("k", n))))
    unpadded <- sub("=+$", "", padded)
    expect_true(grepl("=$", padded))
    h <- esdk_fx_delivery(secret = padded)
    expect_equal(verdifax_verify_webhook(h, body, unpadded, now = .esdk_fx_now)$id, "msg_1")
    expect_equal(verdifax_verify_webhook(h, body, padded, now = .esdk_fx_now)$id, "msg_1")
  }
  # Not base64 at all, a length no base64 can have, or no key: still refused.
  for (bad in c("whsec_", "whsec_a", "whsec_abcde", "whsec_not base64!", "whsec_ab=c")) {
    expect_error(verdifax_verify_webhook(esdk_fx_delivery(), body, bad, now = .esdk_fx_now), "base64",
                 class = "verdifax_webhook_error")
  }
})

test_that("E-hpar-21: format_provider_payload takes a raw response like Python, base64 for non-UTF-8 (R)", {
  sha <- function(text) paste(as.character(openssl::sha256(charToRaw(text))), collapse = "")
  # The shared vector's response as UTF-8 bytes gives the shared payload.
  prompt <- "Say \"hi\" to <b>&\n"
  response <- "café\t\\ /   \u0001 \U0001F600"
  payload <- verdifax_format_provider_payload("anthropic", prompt, charToRaw(enc2utf8(response)))
  expect_identical(enc2utf8(payload), enc2utf8(verdifax_format_provider_payload("anthropic", prompt, response)))
  expect_equal(sha(payload), "3adc179eb067ac68d290b78eaf48442bab6f580fbf4198ce7a7a56cc9c632425")
  # Bytes that are not UTF-8: the shared bytes case.
  bytes <- verdifax_format_provider_payload("openai", "p", as.raw(c(0xff, 0xfe)))
  expect_identical(bytes, "{\"prompt\":\"p\",\"provider\":\"openai\",\"response\":\"base64://4=\"}")
  expect_equal(sha(bytes), "7cee95840090079b374e998b0b1ab1b1b38bc5c26322559eafbc1b38ad032015")
  # A zero byte is UTF-8, written as \u0000 as the other SDKs write it.
  expect_identical(verdifax_format_provider_payload("openai", "p", as.raw(c(0x61, 0x00, 0x62))),
                   "{\"prompt\":\"p\",\"provider\":\"openai\",\"response\":\"a\\u0000b\"}")
  expect_identical(verdifax_format_provider_payload("openai", "p", raw(0)),
                   "{\"prompt\":\"p\",\"provider\":\"openai\",\"response\":\"\"}")
})

test_that("E-du-06: data use categories given as a character vector are refused in R", {
  expect_error(
    verdifax_validate_data_use(list(purpose = "claims.review", basis = "contract", categories = c("health", "finance"))),
    "categories"
  )
})

test_that("E-hpar-22: validate_data_use refuses categories given as a character vector (R)", {
  for (categories in list(c("health", "finance"), "health")) {
    expect_error(
      verdifax_validate_data_use(list(purpose = "claims.review", basis = "contract", categories = categories)),
      "categories"
    )
  }
  got <- verdifax_validate_data_use(list(purpose = "claims.review", basis = "contract", categories = list("health", "finance")))
  expect_equal(unlist(got$categories), c("health", "finance"))
})

test_that("E-mcp-par-15: a runs page answer without total gives total NULL; with total it reads as before (R)", {
  client <- esdk_fx_client()
  without <- "{\"ok\":true,\"limit\":50,\"offset\":0,\"runs\":[]}"
  with_total <- "{\"ok\":true,\"total\":3,\"limit\":50,\"offset\":0,\"runs\":[]}"
  calls <- list(
    function() verdifax_list_runs(client),
    function() verdifax_search_runs(client, status = "ok"),
    function() verdifax_list_account_runs(client)
  )
  for (call in calls) {
    got <- esdk_fx_run(call(), esdk_fx_response(without))
    expect_null(got$error)
    expect_null(got$result$total)
    expect_true(is.list(got$result))
    got <- esdk_fx_run(call(), esdk_fx_response(with_total))
    expect_null(got$error)
    expect_equal(got$result$total, 3)
  }
})

# ── A failed run at a decision stage (E-job-fail-01) ────────────────────────
# Shapes copied from verdifax-orchestrator internal/api: the generic stage
# failure (server.go, executeResponse with no receipt) and the five sealed
# receipts that fill a job step (handlePEPGDeny, handleCCVHalt,
# handleMACCHalt, handleAivpT4Halt, attestation_gap.go).

.jf_failed <- strrep("f", 64)

jf_json <- function(x) as.character(jsonlite::toJSON(x, auto_unbox = TRUE))

jf_ok <- function(n) {
  hash <- strrep(as.character(n), 64)
  esdk_fx_response(jf_json(list(ok = TRUE, run_id = n, duration_ms = 12, record_hash = hash, manifest = list(ManifestHash = hash))))
}

jf_failure <- function() {
  esdk_fx_response(jf_json(list(
    ok = FALSE, run_id = 7, duration_ms = 12,
    error = "stage AIVP_T4: review call failed: upstream timeout",
    error_stage = "AIVP_T4", record_hash = .jf_failed
  )), status = 422)
}

jf_receipt <- function(clock, hash) {
  receipt <- list(envelope_id = "env-1", evaluator_version = "v1", anchor_required = TRUE, hash = hash)
  receipt[[clock]] <- "2026-12-08T00:00:00Z"
  receipt
}

jf_sealed <- function(kind, hash) {
  body <- list(ok = FALSE, run_id = 7, duration_ms = 12, record_hash = hash)
  partial <- list(ManifestHash = strrep("9", 64))
  extra <- switch(kind,
    deny_receipt = list(error = "PEPG denied: R1", error_stage = "PEPG", deny_receipt = jf_receipt("deny_clock", hash), partial_manifest = partial),
    ccv_halt_receipt = list(error = "ccv halted", error_stage = "CCV", ccv_halt_receipt = jf_receipt("halt_clock", hash), partial_manifest = partial),
    macc_halt_receipt = list(error = "macc halted", error_stage = "MACC", macc_halt_receipt = jf_receipt("halt_clock", hash), partial_manifest = partial),
    aivp_t4_halt_receipt = list(error = "aivp-t4 halted", error_stage = "AIVP_T4", aivp_t4_halt_receipt = jf_receipt("halt_clock", hash),
                                partial_manifest = partial, aivp_trace_text = "the reviewed text"),
    attestation_gap_receipt = list(error = "ATTESTATION_GAP", error_stage = "PEPG_ADMISSION",
                                   attestation_gap_receipt = jf_receipt("gap_clock", hash))
  )
  esdk_fx_response(jf_json(c(body, extra)), status = 422)
}

jf_step <- function(job, step_id) {
  verdifax_job_step(job, step_id, payload = "hello", program_id = .esdk_fx_p, route_id = "r",
                    registry_record_hash = strrep("b", 64))
}

# Answers request n with replies[[n]] and returns the previous_record_hashes
# each request sent.
jf_capture <- function(code, replies) {
  previous <- list()
  mock <- function(req) {
    sent <- jsonlite::fromJSON(as.character(do.call(jsonlite::toJSON, c(list(req$body$data), req$body$params))),
                               simplifyVector = FALSE)
    previous <<- c(previous, list(unlist(sent$job$previous_record_hashes)))
    replies[[length(previous)]]
  }
  httr2::with_mocked_responses(mock, code)
  previous
}

test_that("E-job-fail-01: a failed run at a decision stage (AIVP_T4, no receipt) is not a job step, and the step can be sent again", {
  job <- verdifax_job(esdk_fx_client(), "j")
  caught <- NULL
  previous <- jf_capture({
    jf_step(job, "read")
    caught <- tryCatch(jf_step(job, "score"), error = function(e) e)
    expect_s3_class(caught, "httr2_http_422")
    expect_identical(caught$record_hash, .jf_failed)
    expect_identical(names(job$record_hashes), "read")
    expect_null(caught$sealed_receipt)
    jf_step(job, "score")
    jf_step(job, "decide")
  }, list(jf_ok(1), jf_failure(), jf_ok(2), jf_ok(3)))
  expect_identical(previous[[3]], strrep("1", 64))
  expect_identical(previous[[4]], strrep("2", 64))
  expect_false(.jf_failed %in% previous[[4]])
  expect_identical(unlist(job$record_hashes[c("read", "score", "decide")]),
                   c(read = strrep("1", 64), score = strrep("2", 64), decide = strrep("3", 64)))
})

test_that("E-job-fail-01: a 422 with each sealed receipt (AIVP_T4 halt included) is recorded as the step", {
  for (kind in c("aivp_t4_halt_receipt", "deny_receipt", "ccv_halt_receipt", "macc_halt_receipt", "attestation_gap_receipt")) {
    sealed <- strrep("d", 64)
    job <- verdifax_job(esdk_fx_client(), "j")
    caught <- NULL
    previous <- jf_capture({
      jf_step(job, "read")
      caught <- tryCatch(jf_step(job, "score"), error = function(e) e)
      expect_s3_class(caught, "httr2_http_422")
      expect_identical(unname(job$record_hashes[["score"]]), sealed, info = kind)
      expect_identical(caught$sealed_receipt, kind)
      jf_step(job, "decide")
    }, list(jf_ok(1), jf_sealed(kind, sealed), jf_ok(2)))
    expect_identical(previous[[3]], sealed, info = kind)
  }
})

# A deny whose store write failed: the receipt is sent, but no run was
# stored, so run_id is 0 (handlePEPGDeny leaves it out, as omitempty; the
# halt handlers send 0).
jf_unstored <- function(run_id) {
  body <- jsonlite::fromJSON(rawToChar(jf_sealed("deny_receipt", strrep("d", 64))$body), simplifyVector = FALSE)
  body$run_id <- run_id
  esdk_fx_response(jf_json(body), status = 422)
}

test_that("E-job-fail-01: a deny_receipt 422 with run_id 0 or no run_id (not stored) is not a job step, and the step can be sent again", {
  for (run_id in list(0, NULL)) {
    job <- verdifax_job(esdk_fx_client(), "j")
    caught <- NULL
    previous <- jf_capture({
      jf_step(job, "read")
      caught <- tryCatch(jf_step(job, "score"), error = function(e) e)
      expect_s3_class(caught, "httr2_http_422")
      expect_identical(names(job$record_hashes), "read")
      expect_identical(caught$sealed_receipt, "deny_receipt")
      jf_step(job, "score")
    }, list(jf_ok(1), jf_unstored(run_id), jf_ok(2)))
    expect_identical(previous[[3]], strrep("1", 64))
    expect_identical(unname(job$record_hashes[["score"]]), strrep("2", 64))
  }
})
