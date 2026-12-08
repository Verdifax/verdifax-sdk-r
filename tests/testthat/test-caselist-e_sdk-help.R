# Case list group E, SDK helpers part (December 8, 2026). Each test is named
# after its case ID in the Verdifax case list E-sdks-connector-cli.md and
# checks that row's right answer against the working tree. Requests are
# answered by a mock, so nothing reaches the network. Rows fixed after the
# test phase are in test-caselist-e_sdk-fixed.R. The sodium package is not needed: where a test signs, it uses a
# stand-in signer, since only the checks before signing are under test.

esdk_hp_program <- strrep("a", 64)
esdk_hp_record <- strrep("b", 64)
esdk_hp_secret <- paste0("whsec_", jsonlite::base64_enc(charToRaw(strrep("k", 32))))
esdk_hp_now <- 1765000000

esdk_hp_sha <- function(text) {
  paste(as.character(openssl::sha256(charToRaw(enc2utf8(text)))), collapse = "")
}

esdk_hp_delivery <- function(stamp, id = "msg_1", body = "{\"id\":\"msg_1\"}") {
  key <- jsonlite::base64_dec(substring(esdk_hp_secret, 7))
  mac <- openssl::sha256(charToRaw(paste0(id, ".", stamp, ".", body)), key = key)
  list(
    `webhook-id` = id,
    `webhook-timestamp` = stamp,
    `webhook-signature` = paste0("v1,", jsonlite::base64_enc(as.raw(mac)))
  )
}

esdk_hp_fake_signer <- function() {
  signer <- new.env(parent = emptyenv())
  signer$public_key <- as.raw(rep(1, 32))
  signer$sign <- function(message) as.raw(rep(0, 64))
  signer
}

esdk_hp_json <- function(text, status = 200) {
  httr2::response(status_code = status, headers = "Content-Type: application/json", body = charToRaw(text))
}

esdk_hp_client <- function() verdifax_client(base_url = "http://mock.invalid", api_key = "k")

test_that("E-pre-10: approver key proof refuses a key of the wrong length", {
  for (n in c(0, 31, 33, 64)) {
    expect_error(verdifax_approver_key_proof(as.raw(rep(1, n))), "32 raw bytes")
  }
})

test_that("E-hpar-01 (R): signing and approver keys are 32 bytes only, as in Python and Node", {
  expect_error(verdifax_approver_key_proof(as.raw(rep(1, 64))), "32 raw bytes")
  expect_error(verdifax:::.request_signer(as.raw(rep(1, 64))), "32 raw bytes")
})

test_that("E-wv-02: unsorted or repeated kinds and a non-ASCII URL give the sorted form's value", {
  url <- "https://é.example/hook?token=x"
  digest <- esdk_hp_sha(url)
  sorted <- verdifax_webhook_value(url, c("run.refused", "run.sealed", "run.sealed"))
  expect_equal(verdifax_webhook_value(url, c("run.sealed", "run.refused", "run.sealed")), sorted)
  expect_equal(sorted, paste0("sha256=", digest, " kinds=run.refused,run.sealed,run.sealed"))
  expect_equal(verdifax_webhook_value(url, list("b", "B", "a")), paste0("sha256=", digest, " kinds=B,a,b"))
})

test_that("E-s0-06 (SUSPECT; regression test test-case-list.R 'case E-s0-06'): a missing DSE field is refused", {
  expect_error(verdifax_dse_dispatch_hash(NULL, "s", esdk_hp_program, esdk_hp_record))
  expect_error(verdifax_dse_dispatch_hash("e", NULL, esdk_hp_program, esdk_hp_record))
  expect_error(verdifax_dse_dispatch_hash(NA_character_, "s", esdk_hp_program, esdk_hp_record))
})

test_that("E-hpar-26 (R): a missing section 0 field is refused", {
  expect_error(verdifax_dcae_closure_hash(esdk_hp_program, esdk_hp_program, NULL, esdk_hp_program, "S"))
  expect_error(verdifax_cres_receipt_hash(NULL, "f", "d", "a", strrep("c", 64), "r"))
})

test_that("E-s0-07 / E-hpar-18 (R): CRES engine_version \"\" is hashed as given", {
  got <- verdifax_cres_receipt_hash("e", "f", "d", "a", strrep("c", 64), "r", engine_version = "")
  expect_equal(got, esdk_hp_sha(paste(c("verdifax.cres.v1", "e", "f", "d", "a", strrep("c", 64), "r", ""), collapse = "|")))
  expect_false(identical(got, verdifax_cres_receipt_hash("e", "f", "d", "a", strrep("c", 64), "r")))
})

test_that("E-s0-08: Unicode, a dot or a pipe inside envelope_id or sequence_id is hashed as given", {
  env <- "env.1|é"
  seq <- "seq|2.中"
  expect_equal(
    verdifax_dse_dispatch_hash(env, seq, esdk_hp_program, esdk_hp_record),
    esdk_hp_sha(paste0("dse.tcu.dispatch.v1.", env, ".", seq, ".", esdk_hp_program, ".", esdk_hp_record))
  )
})

test_that("E-wbh-07 / E-hpar-10 (R): tolerance 0 passes only a timestamp equal to now", {
  body <- "{\"id\":\"msg_1\"}"
  expect_equal(verdifax_verify_webhook(esdk_hp_delivery(sprintf("%.0f", esdk_hp_now)), body, esdk_hp_secret,
                                       tolerance_seconds = 0, now = esdk_hp_now)$id, "msg_1")
  expect_error(verdifax_verify_webhook(esdk_hp_delivery(sprintf("%.0f", esdk_hp_now - 1)), body, esdk_hp_secret,
                                       tolerance_seconds = 0, now = esdk_hp_now), "timestamp")
  expect_error(verdifax_verify_webhook(esdk_hp_delivery(sprintf("%.0f", esdk_hp_now + 1)), body, esdk_hp_secret,
                                       tolerance_seconds = 0, now = esdk_hp_now), "timestamp")
})

test_that("E-hash-03: sequence 0 is refused in R (Python and Node hash it)", {
  expect_error(verdifax_signal_event_hash("k", strrep("e", 64), "account-1", 0, strrep("0", 64)), "positive")
})

test_that("E-hpar-05 (R): signal_event_hash checks hex, the account pattern and sequence 1 or more", {
  expect_error(verdifax_signal_event_hash("k", "zz", "account-1", 1, strrep("0", 64)))
  expect_error(verdifax_signal_event_hash("k", strrep("e", 64), "nobody", 1, strrep("0", 64)), "account")
  expect_error(verdifax_signal_event_hash("k", strrep("e", 64), "account-1", 1, "zz"))
})

test_that("E-hash-05: a Unicode or very long kind is hashed as UTF-8 bytes", {
  for (kind in c("run.été中", strrep("k", 100000))) {
    pre <- c(charToRaw("verdifax.signal.v1"), as.raw(0), charToRaw(enc2utf8(kind)), as.raw(0),
             charToRaw(strrep("e", 64)), as.raw(0), charToRaw("account-1"), as.raw(0), charToRaw("3"), as.raw(0),
             charToRaw(strrep("0", 64)))
    expect_equal(verdifax_signal_event_hash(kind, strrep("e", 64), "account-1", 3, strrep("0", 64)),
                 paste(as.character(openssl::sha256(pre)), collapse = ""))
  }
})

test_that("E-hpar-03 (R): a zero byte cannot reach a preimage field: an R string cannot hold one", {
  expect_error(rawToChar(as.raw(c(0x61, 0, 0x62))), "nul")
  expect_error(verdifax_owner_change_preimage("account-1", "run.deleted", as.raw(c(0x61, 0)), "t", "n"), "single string")
})

test_that("E-hpar-04 (R): signoff_preimage refuses bad fields", {
  target <- list(kind = "record", run_id = 1, digest = strrep("d", 64))
  expect_error(verdifax_signoff_preimage("c", "zz", target, "approve", "", "t", "n"), "previous_signoff_hash")
  expect_error(verdifax_signoff_preimage("c", strrep("a", 64), target, "maybe", "", "t", "n"), "decision")
  expect_error(verdifax_signoff_preimage("c", strrep("a", 64), modifyList(target, list(run_id = 0)), "approve", "", "t", "n"))
})

test_that("E-hpar-02 (R side): the activation preimage refuses a document or previous hash that is not 64 hex", {
  expect_error(verdifax_policy_activation_preimage("api-key-7", "zz", strrep("0", 64), "t", "n"))
  expect_error(verdifax_policy_activation_preimage("api-key-7", strrep("a", 64), "zz", "t", "n"))
})

test_that("E-feed-15 / E-hpar-13 (R): a page with no events list is refused as malformed", {
  expect_error(verdifax:::.check_signals_page(list(next_after = 0, newest = 0), 0), "no events list")
})

test_that("E-hpar-11 (R): follow with wait 0 sends wait=0", {
  seen <- character(0)
  page <- sprintf("{\"events\":[{\"id\":\"account-7/1\",\"data\":{\"kind\":\"run.refused\",\"sequence\":1,\"event_hash\":\"%s\",\"entry\":{}}}],\"next_after\":1,\"newest\":1}", strrep("f", 64))
  httr2::with_mocked_responses(function(req) {
    seen <<- c(seen, httr2::req_get_url(req))
    esdk_hp_json(page)
  }, verdifax_follow_signals(esdk_hp_client(), function(event) FALSE, wait = 0))
  expect_match(seen[[1]], "wait=0")
})

test_that("E-pend-09 (SUSPECT; regression test test-case-list.R 'case E-pend-09'): a run id above 2147483647 is listed with its id", {
  events <- list(
    list(id = "1", data = list(kind = "run.sealed", entry = list(run_id = 3000000000, signoff_required = TRUE))),
    list(id = "2", data = list(kind = "run.sealed", entry = list(run_id = 7, signoff_required = TRUE)))
  )
  expect_no_warning(got <- verdifax_pending_signoffs(events))
  expect_equal(got, c(3000000000, 7))
})

test_that("E-hpar-15 (R): a signoff.recorded event with no entry key is skipped", {
  events <- list(
    list(id = "1", data = list(kind = "run.sealed", entry = list(run_id = 5, signoff_required = TRUE))),
    list(id = "2", data = list(kind = "signoff.recorded"))
  )
  expect_equal(verdifax_pending_signoffs(events), 5L)
})

esdk_hp_rif_document <- function() {
  vector <- jsonlite::fromJSON(test_path("sdk-rule-in-force-vector.json"), simplifyVector = FALSE)
  as.character(jsonlite::toJSON(vector$cases[[1]]$document, auto_unbox = TRUE, null = "null", digits = 22))
}

test_that("E-rif-14 / E-hpar-16 (R): a history that is not a list, JSON null included, is refused", {
  for (history in c("null", "5", "{\"a\":1}")) {
    expect_error(verdifax_rule_in_force(esdk_hp_rif_document(), history), "must be a list", info = history)
  }
})

test_that("E-rif-16 (R): history text that does not parse is a validation error", {
  expect_error(verdifax_rule_in_force(esdk_hp_rif_document(), "{bad"), "not JSON")
})

test_that("E-hpar-17 (R): stop scope \"\" is refused, as Python and Node refuse it", {
  expect_error(verdifax_account_stop_subject("stop", 1, signoffs = ""), "signoffs")
  expect_error(verdifax_account_stop_subject("stop", 1, webhooks = ""), "webhooks")
})

test_that("E-hmac-04 (R): non-ASCII is hashed as UTF-8 and invalid UTF-8 is refused", {
  key <- charToRaw(strrep("k", 32))
  mac <- as.raw(openssl::sha256(charToRaw(enc2utf8("é中")), key = key))
  expect_equal(verdifax_hmac_sha256_reference(key, "é中"), paste0("hmac-sha256:", paste(as.character(mac), collapse = "")))
  expect_error(verdifax_hmac_sha256_reference(key, rawToChar(as.raw(c(0x61, 0xff)))))
})

test_that("E-env-03 (R): empty seeds give NULL", {
  ctx <- verdifax_capture_environment(list(), include_dependencies = FALSE, include_git = FALSE, include_container = FALSE)
  expect_null(ctx$random_seeds)
})

test_that("E-env-07 (SUSPECT; regression test test-case-list.R 'case E-env-07'): 64-bit Windows R gives windows/amd64", {
  f <- verdifax_capture_environment
  e <- new.env(parent = environment(f))
  e$Sys.info <- function() c(sysname = "Windows", release = "r", version = "v", nodename = "n",
                             machine = "x86-64", login = "u", user = "u", effective_user = "u")
  environment(f) <- e
  expect_equal(f(include_dependencies = FALSE, include_git = FALSE, include_container = FALSE)$platform, "windows/amd64")
})

test_that("E-sign-10 / E-hpar-20 (R): a field holding invalid UTF-8 is refused before it is signed", {
  bad <- rawToChar(as.raw(c(0x61, 0xff)))
  body <- list(payload = bad, program_id = esdk_hp_program, route_id = "r", registry_record_hash = esdk_hp_record)
  expect_error(verdifax:::.request_signature(esdk_hp_fake_signer(), body, "t", "n"), "UTF8", fixed = TRUE, useBytes = TRUE)
  body2 <- list(payload = "x", program_id = esdk_hp_program, route_id = bad, registry_record_hash = esdk_hp_record)
  expect_error(verdifax:::.request_signature(esdk_hp_fake_signer(), body2, "t", "n"), "UTF8", fixed = TRUE, useBytes = TRUE)
})

test_that("E-hpar-24 (R side): a job step success with no hash stops and returns nothing", {
  job <- verdifax_job(esdk_hp_client(), "loan-1")
  httr2::with_mocked_responses(function(req) esdk_hp_json("{\"ok\":true,\"run_id\":7}"), {
    expect_error(verdifax_job_step(job, "one", payload = "p", program_id = esdk_hp_program, route_id = "route",
                                   registry_record_hash = esdk_hp_record), "no record_hash or manifest_hash")
  })
  expect_length(job$record_hashes, 0)
})
