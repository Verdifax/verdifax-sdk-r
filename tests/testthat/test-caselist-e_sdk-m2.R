# Case list group e_sdk, part m2: SDK methods for publications, accounts and
# keys, the account stop, policies, sign-offs, signals, webhooks, summaries,
# admin routes and the methods parity gaps. Each test carries its case ID
# (Verdifax case list E-sdks-connector-cli.md) and checks that row's
# right answer against the working tree. Requests are answered by a mock, so
# nothing reaches the network. Tests of signed owner changes need the sodium
# package and skip without it, as the rest of this suite does.

.esdk_m2_p <- strrep("a", 64)
.esdk_m2_r <- strrep("b", 64)
.esdk_m2_h <- strrep("c", 64)
.esdk_m2_seed <- as.raw(rep(7L, 32))

esdk_m2_client <- function(signing_key = NULL, max_retries = 0) {
  verdifax_client(
    base_url = "http://mock.invalid", api_key = "k", signing_key = signing_key,
    max_retries = max_retries, retry_base_delay = 0
  )
}

esdk_m2_response <- function(text, status = 200, type = "application/json", headers = list()) {
  header_lines <- c(
    paste0("Content-Type: ", type),
    unlist(Map(function(n, v) paste0(n, ": ", v), names(headers), headers))
  )
  httr2::response(status_code = status, headers = header_lines, body = charToRaw(text))
}

# The JSON text a request carries, serialized as httr2 serializes it.
esdk_m2_wire <- function(req) {
  body <- req$body
  if (is.null(body) || is.null(body$data)) {
    return(NULL)
  }
  as.character(do.call(jsonlite::toJSON, c(list(body$data), body$params)))
}

# Runs `code`, answering each request with `reply(req, n)` (a response), and
# returns list(result =, error =, sent =) where sent holds each request's
# method, path, query and JSON text.
esdk_m2_run <- function(code, reply) {
  sent <- list()
  mock <- function(req) {
    url <- httr2::url_parse(httr2::req_get_url(req))
    sent[[length(sent) + 1]] <<- list(
      method = req$method %||% (if (is.null(req$body)) "GET" else "POST"),
      path = url$path,
      query = url$query,
      json = esdk_m2_wire(req)
    )
    reply(req, length(sent))
  }
  result <- NULL
  error <- NULL
  tryCatch(
    result <- httr2::with_mocked_responses(mock, code),
    error = function(e) error <<- e
  )
  list(result = result, error = error, sent = sent)
}

esdk_m2_fixed <- function(text, status = 200, ...) {
  function(req, n) esdk_m2_response(text, status, ...)
}

# ── API errors the server gives, passed on with their status, never retried ──

esdk_m2_api_errors <- list(
  # E-pub-04
  list(id = "E-pub-04 publish", status = 404, call = function(c) verdifax_publish_run(c, 42)),
  # E-pub-04
  list(id = "E-pub-04 unpublish", status = 404, call = function(c) verdifax_unpublish_run(c, 42)),
  # E-pub-08
  list(id = "E-pub-08 receipt by token", status = 404, call = function(c) verdifax_get_public_receipt_by_token(c, strrep("0", 32))),
  # E-pub-08
  list(id = "E-pub-08 bundle by token", status = 404, call = function(c) verdifax_get_public_bundle_by_token(c, strrep("0", 32))),
  # E-acct-02
  list(id = "E-acct-02 owner key on a run route", status = 403, call = function(c) verdifax_get_run(c, 42)),
  # E-acct-05
  list(id = "E-acct-05 unknown time zone", status = 400, call = function(c) verdifax_set_account_time_zone(c, "Mars/Base")),
  # E-acct-21
  list(id = "E-acct-21 allowlists not accepted yet", status = 409,
       call = function(c) verdifax_create_account_key(c, "agent", allowed_tools = "verify_record")),
  # E-mstop-08 (the server's 409 for a stop while the owner's stands, here on an unsigned stop)
  list(id = "E-mstop-08 owner stop already stands", status = 409, call = function(c) verdifax_stop_account(c, unsigned = TRUE)),
  # E-mstop-10
  list(id = "E-mstop-10 member key not granted account_stop", status = 403, call = function(c) verdifax_stop_account(c, unsigned = TRUE)),
  # E-sig-06
  list(id = "E-sig-06 two waits already open", status = 429, call = function(c) verdifax_get_signals(c, wait = 10)),
  # E-sum-04
  list(id = "E-sum-04 too recent", status = 422,
       call = function(c) verdifax_create_summary(c, "2026-12-07T00:00:00Z", "2026-12-07T23:59:00Z")),
  # E-sum-04
  list(id = "E-sum-04 reversed", status = 400,
       call = function(c) verdifax_create_summary(c, "2026-12-02T00:00:00Z", "2026-12-01T00:00:00Z")),
  # E-sum-11
  list(id = "E-sum-11 summary of another account", status = 404, call = function(c) verdifax_get_summary(c, 9)),
  # E-adm-09
  list(id = "E-adm-09 admin delete blocked", status = 409, call = function(c) verdifax_admin_delete_run(c, 42)),
  # E-adm-14
  list(id = "E-adm-14 admin stop blocked", status = 409, call = function(c) verdifax_admin_stop_account(c, 7)),
  # E-adm-16
  list(id = "E-adm-16 admin resume with no Verdifax stop", status = 409, call = function(c) verdifax_admin_resume_account(c, 7, 5)),
  # E-adm-20
  list(id = "E-adm-20 admin erase not its run", status = 404, call = function(c) verdifax_admin_erase(c, 42, "payload", .esdk_m2_h)),
  # E-adm-20
  list(id = "E-adm-20 admin erase by an owner key", status = 403, call = function(c) verdifax_admin_erase(c, 42, "payload", .esdk_m2_h))
)

for (case in esdk_m2_api_errors) {
  local({
    tc <- case
    test_that(paste0("case ", tc$id, ": the server's ", tc$status, " stops with its message, sent once"), {
      message <- paste("refused for", tc$id)
      got <- esdk_m2_run(tc$call(esdk_m2_client(max_retries = if (tc$status == 429) 0 else 3)),
                         esdk_m2_fixed(sprintf("{\"ok\":false,\"error\":\"%s\"}", message), tc$status))
      expect_s3_class(got$error, paste0("httr2_http_", tc$status))
      expect_match(conditionMessage(got$error), message, fixed = TRUE)
      expect_length(got$sent, 1)
    })
  })
}

# Signed owner changes the server refuses; these need sodium to sign.
esdk_m2_signed_errors <- list(
  # E-acct-26
  list(id = "E-acct-26 register_request_key conflict", status = 409, call = function(c) verdifax_register_request_key(c)),
  # E-acct-43
  list(id = "E-acct-43 delete_run wrong hash or public", status = 409,
       call = function(c) verdifax_delete_run(c, 42, .esdk_m2_h, account_id = "account-7")),
  # E-mstop-14
  list(id = "E-mstop-14 resume names another stop", status = 409,
       call = function(c) verdifax_resume_account(c, 5, key_id = 12, account_id = "account-7")),
  # E-wh-06
  list(id = "E-wh-06 ten webhooks already", status = 409,
       call = function(c) verdifax_create_webhook(c, "https://hooks.example.com/v", account_id = "account-7")),
  # E-wh-07
  list(id = "E-wh-07 url stored differently", status = 400,
       call = function(c) verdifax_create_webhook(c, "https://Hooks.Example.com/v", account_id = "account-7"))
)

for (case in esdk_m2_signed_errors) {
  local({
    tc <- case
    test_that(paste0("case ", tc$id, ": the server's ", tc$status, " on a signed change stops with its message, sent once"), {
      skip_if_not_installed("sodium")
      message <- paste("refused for", tc$id)
      got <- esdk_m2_run(tc$call(esdk_m2_client(signing_key = .esdk_m2_seed, max_retries = 3)),
                         esdk_m2_fixed(sprintf("{\"ok\":false,\"error\":\"%s\"}", message), tc$status))
      expect_s3_class(got$error, paste0("httr2_http_", tc$status))
      expect_match(conditionMessage(got$error), message, fixed = TRUE)
      expect_length(got$sent, 1)
    })
  })
}

# ── publications ──────────────────────────────────────────────────────────────

test_that("case E-pub-02: publishing a public record returns it as it is, with publication null", {
  got <- esdk_m2_run(verdifax_publish_run(esdk_m2_client(), 42),
                     esdk_m2_fixed("{\"ok\":true,\"run_id\":42,\"public\":true,\"publication\":null}"))
  expect_null(got$error)
  expect_true(got$result$public)
  expect_null(got$result$publication)
  expect_equal(got$sent[[1]]$path, "/account/runs/42/publish")
})

test_that("case E-pub-05: publish and unpublish with a bad run id send nothing", {
  for (bad in list(0, -1, 1.5, "1", NA, TRUE)) {
    got <- esdk_m2_run(verdifax_publish_run(esdk_m2_client(), bad), esdk_m2_fixed("{}"))
    expect_false(is.null(got$error))
    expect_length(got$sent, 0)
    got <- esdk_m2_run(verdifax_unpublish_run(esdk_m2_client(), bad), esdk_m2_fixed("{}"))
    expect_false(is.null(got$error))
    expect_length(got$sent, 0)
  }
})

test_that("case E-pub-11: a receipt, bundle or sign-off by an empty token sends nothing", {
  for (call in list(verdifax_get_public_receipt_by_token, verdifax_get_public_bundle_by_token,
                    verdifax_get_public_signoff_by_token)) {
    got <- esdk_m2_run(call(esdk_m2_client(), ""), esdk_m2_fixed("{}"))
    expect_match(conditionMessage(got$error), "token is required")
    expect_length(got$sent, 0)
  }
})

# ── account and keys ──────────────────────────────────────────────────────────

test_that("case E-acct-04: R counts a time zone's characters and refuses over 64", {
  got <- esdk_m2_run(verdifax_set_account_time_zone(esdk_m2_client(), strrep("a", 65)), esdk_m2_fixed("{\"ok\":true}"))
  expect_match(conditionMessage(got$error), "64 characters")
  expect_length(got$sent, 0)
  got <- esdk_m2_run(verdifax_set_account_time_zone(esdk_m2_client(), strrep("é", 64)), esdk_m2_fixed("{\"ok\":true}"))
  expect_null(got$error)
  expect_length(got$sent, 1)
})

test_that("case E-acct-10: a setting answer with no account_change is an error", {
  skip_if_not_installed("sodium")
  got <- esdk_m2_run(
    verdifax_set_account_setting(esdk_m2_client(.esdk_m2_seed), "verdifax-deletion", "blocked", account_id = "account-7"),
    esdk_m2_fixed("{\"ok\":true,\"setting\":\"verdifax-deletion\",\"value\":\"blocked\"}")
  )
  expect_false(is.null(got$error))
})

test_that("case E-acct-16: R refuses an empty name and a non-string expires_at", {
  # A blank name is an open finding (test-caselist-e_sdk-m2-open.R).
  got <- esdk_m2_run(verdifax_create_account_key(esdk_m2_client(), ""), esdk_m2_fixed("{\"ok\":true}"))
  expect_match(conditionMessage(got$error), "name is required")
  got <- esdk_m2_run(verdifax_create_account_key(esdk_m2_client(), "n", expires_at = 20270101), esdk_m2_fixed("{\"ok\":true}"))
  expect_match(conditionMessage(got$error), "expires_at")
  expect_length(got$sent, 0)
})

test_that("case E-acct-31: clear_request_key with no signing key sends no body", {
  got <- esdk_m2_run(verdifax_clear_request_key(esdk_m2_client()), esdk_m2_fixed("{\"ok\":true}"))
  expect_null(got$error)
  expect_equal(got$sent[[1]]$method, "DELETE")
  expect_null(got$sent[[1]]$json)
})

test_that("case E-acct-40: the account CSV with its counts is returned, and without them is refused", {
  text <- "run_id,status\n1,completed\n"
  got <- esdk_m2_run(verdifax_export_account_runs_csv(esdk_m2_client()), esdk_m2_fixed(
    text, type = "text/csv", headers = list("X-Verdifax-Total" = "1", "X-Verdifax-Truncated" = "true")
  ))
  expect_null(got$error)
  expect_equal(got$result$csv, text)
  expect_equal(got$result$total, 1)
  expect_true(got$result$truncated)
  expect_equal(got$sent[[1]]$path, "/account/runs/export")
  for (headers in list(list(), list("X-Verdifax-Total" = "1"), list("X-Verdifax-Total" = "x", "X-Verdifax-Truncated" = "false"))) {
    got <- esdk_m2_run(verdifax_export_account_runs_csv(esdk_m2_client()), esdk_m2_fixed(text, type = "text/csv", headers = headers))
    expect_match(conditionMessage(got$error), "verdifax_export_account_runs", fixed = TRUE)
  }
})

# ── account stop ──────────────────────────────────────────────────────────────

test_that("case E-mstop-07 and E-mpar-18: R ignores key_id and account_id on an unsigned stop", {
  # E-mstop-07
  # E-mpar-18
  got <- esdk_m2_run(verdifax_stop_account(esdk_m2_client(), unsigned = TRUE, key_id = 0, account_id = "7"),
                     esdk_m2_fixed("{\"ok\":true}"))
  expect_length(got$sent, 1)
  expect_equal(got$sent[[1]]$path, "/account/stop")
  expect_equal(jsonlite::fromJSON(got$sent[[1]]$json), list(signoffs = "accept", webhooks = "continue"))
})

esdk_m2_stop_reply <- function(holds) {
  function(req, n) {
    path <- httr2::url_parse(httr2::req_get_url(req))$path
    if (identical(path, "/account")) return(esdk_m2_response("{\"ok\":true,\"account_id\":\"account-7\"}"))
    if (identical(path, "/account/keys")) return(esdk_m2_response("{\"ok\":true,\"keys\":[{\"id\":12,\"owner\":true,\"revoked\":false}]}"))
    if (identical(path, "/account/stop")) return(esdk_m2_response(sprintf("{\"ok\":true,\"stopped\":true,\"holds\":%s}", holds)))
    esdk_m2_response("{\"ok\":true,\"account_stop\":{\"format\":\"verdifax.account-stop.v1\"}}")
  }
}

test_that("case E-mstop-13: resume_account with no owner stop standing sends nothing", {
  skip_if_not_installed("sodium")
  got <- esdk_m2_run(verdifax_resume_account(esdk_m2_client(.esdk_m2_seed)),
                     esdk_m2_stop_reply("[{\"holder\":\"verdifax\",\"stop_sequence\":5}]"))
  expect_match(conditionMessage(got$error), "no owner stop")
  expect_false(any(vapply(got$sent, function(s) identical(s$path, "/account/resume"), logical(1))))
})

test_that("case E-mstop-15 and E-mstop-17: R's resume names the first owner hold, never Verdifax's", {
  # E-mstop-15
  # E-mstop-17
  skip_if_not_installed("sodium")
  got <- esdk_m2_run(verdifax_resume_account(esdk_m2_client(.esdk_m2_seed)), esdk_m2_stop_reply(
    "[{\"holder\":\"owner\",\"stop_sequence\":30},{\"holder\":\"verdifax\",\"stop_sequence\":5},{\"holder\":\"owner\",\"stop_sequence\":41}]"
  ))
  post <- Filter(function(s) identical(s$path, "/account/resume"), got$sent)
  expect_length(post, 1)
  expect_equal(jsonlite::fromJSON(post[[1]]$json)$lifts_sequence, 30)
})

# ── policies ──────────────────────────────────────────────────────────────────

test_that("case E-pol-03: R refuses text that is not valid UTF-8", {
  # R sending an empty document is an open finding (test-caselist-e_sdk-m2-open.R).
  got <- esdk_m2_run(verdifax_upload_policy(esdk_m2_client(), rawToChar(as.raw(c(0x72, 0xff)))), esdk_m2_fixed("{\"ok\":true}"))
  expect_match(conditionMessage(got$error), "UTF-8")
  expect_length(got$sent, 0)
})

test_that("case E-pol-08: test_policy with a document_hash not 64 hex sends nothing", {
  got <- esdk_m2_run(verdifax_test_policy(esdk_m2_client(), list(), document_hash = "zz"), esdk_m2_fixed("{\"ok\":true}"))
  expect_match(conditionMessage(got$error), "document_hash")
  expect_length(got$sent, 0)
})

test_that("case E-pol-09: ai_output_declared TRUE sends true, FALSE sends nothing, a non-boolean is refused", {
  got <- esdk_m2_run({
    verdifax_test_policy(esdk_m2_client(), list(a = 1), document = "d", ai_output_declared = TRUE)
    verdifax_test_policy(esdk_m2_client(), list(a = 1), document = "d", ai_output_declared = FALSE)
  }, esdk_m2_fixed("{\"ok\":true}"))
  expect_match(got$sent[[1]]$json, "\"ai_output_declared\":true", fixed = TRUE)
  expect_false(grepl("ai_output_declared", got$sent[[2]]$json))
  for (bad in list("yes", 1, NA)) {
    got <- esdk_m2_run(verdifax_test_policy(esdk_m2_client(), list(a = 1), document = "d", ai_output_declared = bad),
                       esdk_m2_fixed("{\"ok\":true}"))
    expect_match(conditionMessage(got$error), "ai_output_declared")
    expect_length(got$sent, 0)
  }
})

test_that("case E-pol-10: empty inputs are sent as a JSON object", {
  got <- esdk_m2_run(verdifax_test_policy(esdk_m2_client(), list(), document = "d"), esdk_m2_fixed("{\"ok\":true}"))
  expect_match(got$sent[[1]]$json, "\"inputs\":{}", fixed = TRUE)
})

test_that("case E-pol-17: R returns NULL for an activation answer with none", {
  got <- esdk_m2_run(verdifax_activate_policy(esdk_m2_client(), .esdk_m2_h), function(req, n) {
    if (n == 1) {
      return(esdk_m2_response(sprintf(
        "{\"ok\":true,\"chain_id\":\"key-3\",\"newest_activation_hash\":\"%s\",\"policies\":[]}", strrep("0", 64)
      )))
    }
    esdk_m2_response("{\"ok\":true}")
  })
  expect_null(got$error)
  expect_null(got$result)
  expect_length(got$sent, 2)
})

test_that("case E-mpar-13: R refuses a newest_activation_hash that is not hex", {
  skip_if_not_installed("sodium")
  got <- esdk_m2_run(verdifax_activate_policy(esdk_m2_client(.esdk_m2_seed), .esdk_m2_h), function(req, n) {
    esdk_m2_response(sprintf("{\"ok\":true,\"chain_id\":\"key-3\",\"newest_activation_hash\":\"%s\",\"policies\":[]}", strrep("z", 64)))
  })
  expect_false(is.null(got$error))
  expect_length(got$sent, 1)
})

# ── sign-offs ─────────────────────────────────────────────────────────────────

test_that("case E-so-04: the trimmed name is measured and the whole name sent", {
  skip_if_not_installed("sodium")
  name <- paste0("  ", strrep("n", 200), "  ")
  got <- esdk_m2_run(verdifax_register_approver(esdk_m2_client(), as.raw(64:95), name), esdk_m2_fixed("{\"ok\":true,\"id\":1}", 201))
  expect_null(got$error)
  expect_equal(jsonlite::fromJSON(got$sent[[1]]$json)$name, name)
  got <- esdk_m2_run(verdifax_register_approver(esdk_m2_client(), as.raw(64:95), paste0(" ", strrep("n", 201), " ")),
                     esdk_m2_fixed("{\"ok\":true}"))
  expect_false(is.null(got$error))
  expect_length(got$sent, 0)
})

test_that("case E-so-20: a run with no sign-offs gives an empty list", {
  got <- esdk_m2_run(verdifax_get_signoffs(esdk_m2_client(), 42), esdk_m2_fixed("[]"))
  expect_null(got$error)
  expect_length(jsonlite::fromJSON(got$result, simplifyVector = FALSE), 0)
})

test_that("case E-so-23: sign-off lists and history keep numbers past 2^53 as the server's text", {
  text <- "[{\"format\":\"verdifax.signoff.v1\",\"sequence\":9007199254740993}]"
  for (call in list(function(c) verdifax_get_signoffs(c, 42), verdifax_get_signoff_history)) {
    got <- esdk_m2_run(call(esdk_m2_client()), esdk_m2_fixed(text))
    expect_equal(as.character(got$result), text)
  }
})

# ── webhooks ──────────────────────────────────────────────────────────────────

test_that("case E-wh-02 and E-mpar-16: R leaves types out when none or none named", {
  # E-wh-02
  # E-mpar-16
  skip_if_not_installed("sodium")
  for (types in list(NULL, character(0))) {
    got <- esdk_m2_run(verdifax_create_webhook(esdk_m2_client(.esdk_m2_seed), "https://hooks.example.com/v",
                                               types = types, account_id = "account-7"),
                       esdk_m2_fixed("{\"ok\":true}"))
    expect_false(grepl("\"types\"", got$sent[[1]]$json))
  }
})

test_that("case E-wh-03: a url not starting https://, a repeated kind or an unknown kind sends nothing", {
  cases <- list(
    list("http://hooks.example.com/v", NULL),
    list("hooks.example.com", NULL),
    list("https://hooks.example.com/v", c("run.refused", "run.refused")),
    list("https://hooks.example.com/v", "no.such.kind")
  )
  for (tc in cases) {
    got <- esdk_m2_run(verdifax_create_webhook(esdk_m2_client(.esdk_m2_seed), tc[[1]], types = tc[[2]], account_id = "account-7"),
                       esdk_m2_fixed("{\"ok\":true}"))
    expect_false(is.null(got$error))
    expect_length(got$sent, 0)
  }
})

# ── summaries ─────────────────────────────────────────────────────────────────

test_that("case E-sum-08: a summary list answer with no list is an error", {
  got <- esdk_m2_run(verdifax_list_summaries(esdk_m2_client()), esdk_m2_fixed("{\"ok\":true}"))
  expect_match(conditionMessage(got$error), "no summaries list")
})

test_that("case E-sum-13: R refuses target 0", {
  got <- esdk_m2_run(verdifax_get_response_times(esdk_m2_client(), "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", target = 0),
                     esdk_m2_fixed("{\"ok\":true}"))
  expect_match(conditionMessage(got$error), "target")
  expect_length(got$sent, 0)
})

# ── admin ─────────────────────────────────────────────────────────────────────

test_that("case E-adm-04: admin_create_key refuses an empty name and account 0, and sends a blank name", {
  got <- esdk_m2_run(verdifax_admin_create_key(esdk_m2_client(), ""), esdk_m2_fixed("{\"ok\":true}"))
  expect_match(conditionMessage(got$error), "name is required")
  got <- esdk_m2_run(verdifax_admin_create_key(esdk_m2_client(), "n", account_id = 0), esdk_m2_fixed("{\"ok\":true}"))
  expect_false(is.null(got$error))
  expect_length(got$sent, 0)
  got <- esdk_m2_run(verdifax_admin_create_key(esdk_m2_client(), "  "), esdk_m2_fixed("{\"ok\":true}"))
  expect_equal(got$sent[[1]]$json, "{\"name\":\"  \"}")
})

test_that("case E-adm-18: admin_erase refuses an empty or NA field_path, a bad hash and run_id 0", {
  # The case list says R sends a field_path of NA as null; the working tree
  # refuses it before sending.
  cases <- list(
    list(42, "", .esdk_m2_h), list(42, NA, .esdk_m2_h), list(42, "payload", "zz"), list(0, "payload", .esdk_m2_h)
  )
  for (tc in cases) {
    got <- esdk_m2_run(verdifax_admin_erase(esdk_m2_client(), tc[[1]], tc[[2]], tc[[3]]), esdk_m2_fixed("{\"ok\":true}"))
    expect_false(is.null(got$error))
    expect_length(got$sent, 0)
  }
})

# ── methods parity gaps ───────────────────────────────────────────────────────

test_that("case E-mpar-01: R sends UTF-8 bytes as payload_text", {
  got <- esdk_m2_run(verdifax_attest(esdk_m2_client(), charToRaw("héllo"), .esdk_m2_p, "r", .esdk_m2_r),
                     esdk_m2_fixed("{\"ok\":true,\"run_id\":1}"))
  body <- jsonlite::fromJSON(got$sent[[1]]$json)
  expect_equal(body$payload_text, "héllo")
  expect_null(body[["payload"]])
})

test_that("case E-mpar-02: R refuses an empty payload before sending, as Node and Go do (since E-exec-10)", {
  got <- esdk_m2_run(verdifax_attest(esdk_m2_client(), "", .esdk_m2_p, "r", .esdk_m2_r), esdk_m2_fixed("{\"ok\":true,\"run_id\":1}"))
  expect_s3_class(got$error, "verdifax_validation_error")
  expect_length(got$sent, 0)
})

test_that("case E-mpar-04: R refuses non-integer, logical and infinite run ids", {
  for (bad in list(1.5, TRUE, Inf, "7", 0, -3)) {
    got <- esdk_m2_run(verdifax_get_run(esdk_m2_client(), bad), esdk_m2_fixed("{}"))
    expect_match(conditionMessage(got$error), "run_id")
    expect_length(got$sent, 0)
  }
})

test_that("case E-mpar-05: R sends zero and negative paging for the server to judge", {
  got <- esdk_m2_run({
    verdifax_list_runs(esdk_m2_client(), limit = 0, offset = -1)
    verdifax_list_account_runs(esdk_m2_client(), limit = 0, offset = -1)
    verdifax_list_attestations(esdk_m2_client(), limit = 0, offset = -1)
    verdifax_search_runs(esdk_m2_client(), limit = -1, offset = 0)
  }, esdk_m2_fixed("{\"ok\":true,\"runs\":[],\"total\":0}"))
  expect_equal(vapply(got$sent, function(s) paste0(s$query$limit, ",", s$query$offset), character(1)),
               c("0,-1", "0,-1", "0,-1", "-1,0"))
})

test_that("case E-mpar-06: R returns NULL for a missing list", {
  for (call in list(function(c) verdifax_list_runs(c)$runs, function(c) verdifax_list_deletion_receipts(c, 42),
                    verdifax_admin_list_keys, verdifax_admin_list_accounts)) {
    got <- esdk_m2_run(call(esdk_m2_client()), esdk_m2_fixed("{\"ok\":true}"))
    expect_null(got$error)
    expect_null(got$result)
  }
})

test_that("case E-mpar-07: a 404 on a run read is an httr2_http_404 error", {
  got <- esdk_m2_run(verdifax_get_run(esdk_m2_client(), 5), esdk_m2_fixed("{\"error\":\"run not found\"}", 404))
  expect_s3_class(got$error, "httr2_http_404")
})

test_that("case E-mpar-08: R keeps a number past 2^53 exactly, as its digits", {
  # The case list says R doubles round these numbers; the working tree reads
  # an integer past 2^53 as a string of its digits and keeps the server's text.
  got <- esdk_m2_run(verdifax_get_deny_receipt(esdk_m2_client(), 42), esdk_m2_fixed("{\"ok\":true,\"sequence\":9007199254740993}"))
  expect_identical(got$result$sequence, "9007199254740993")
})

test_that("case E-mpar-09 and E-mpar-10: R refuses an unknown attested_context key and an origin hash", {
  # E-mpar-09
  # E-mpar-10
  got <- esdk_m2_run(verdifax_execute(esdk_m2_client(), "p", .esdk_m2_p, "r", .esdk_m2_r, attested_context = list(no_such_field = "x")),
                     esdk_m2_fixed("{\"ok\":true}"))
  expect_match(conditionMessage(got$error), "unknown field")
  got <- esdk_m2_run(verdifax_execute(esdk_m2_client(), "p", .esdk_m2_p, "r", .esdk_m2_r,
                                      request_substance = list(origin = list(source_ip_hash = .esdk_m2_h))),
                     esdk_m2_fixed("{\"ok\":true}"))
  expect_match(conditionMessage(got$error), "computed by the server")
  expect_length(got$sent, 0)
})

test_that("case E-mpar-11: R's attest takes one payload argument", {
  args <- names(formals(verdifax_attest))
  expect_true("payload" %in% args)
  expect_false("payload_text" %in% args)
})

test_that("case E-mpar-12: R leaves an empty policy_context out", {
  got <- esdk_m2_run(verdifax_execute(esdk_m2_client(), "p", .esdk_m2_p, "r", .esdk_m2_r, policy_context = list()),
                     esdk_m2_fixed("{\"ok\":true}"))
  expect_false(grepl("policy_context", got$sent[[1]]$json))
})

test_that("case E-mpar-15: R refuses a non-string tier and expires_at", {
  for (call in list(function(c) verdifax_admin_create_account(c, "n", tier = 5),
                    function(c) verdifax_admin_create_account(c, "n", expires_at = 5),
                    function(c) verdifax_create_account_key(c, "n", expires_at = 5))) {
    got <- esdk_m2_run(call(esdk_m2_client()), esdk_m2_fixed("{\"ok\":true}"))
    expect_false(is.null(got$error))
    expect_length(got$sent, 0)
  }
})

test_that("case E-mpar-19: the owner sign-off read and the POST report.pdf route, called locally", {
  got <- esdk_m2_run({
    verdifax_get_signoffs(esdk_m2_client(), 42, as_owner = TRUE)
    verdifax_download_audit_pdf(esdk_m2_client(), 42, ai_output_text = "the answer")
  }, function(req, n) {
    if (n == 1) return(esdk_m2_response("[]"))
    esdk_m2_response("%PDF-1.7\n", type = "application/pdf")
  })
  expect_null(got$error)
  expect_equal(vapply(got$sent, function(s) s$path, character(1)), c("/account/runs/42/signoffs", "/runs/42/report.pdf"))
  expect_match(got$sent[[2]]$json, "\"ai_output_text\":\"the answer\"", fixed = TRUE)
})

test_that("case E-mpar-22: a create call whose answer fails the check stops and returns no secret", {
  got <- esdk_m2_run(verdifax_create_account_key(esdk_m2_client(), "agent", allowed_tools = "verify_record"),
                     esdk_m2_fixed("{\"ok\":true,\"id\":40,\"secret\":\"s\",\"allowed_tools\":[\"get_record\"]}"))
  expect_false(is.null(got$error))
  expect_null(got$result)
  expect_length(got$sent, 1)
})
