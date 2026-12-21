# Round 64, part 1: the data-use declaration and its keyed reference, the
# declared client, the new feed kinds, the account stop, the owner's
# verdifax-stop setting, a sign-off refused during a stop, and a member key's
# tool allowlist. The shared vectors sdk-data-use-vector.json and
# sdk-account-stop-vector.json hold the four SDKs and the server to the same
# answers. Requests are captured by a mock, so nothing reaches the network.

.r64_seed <- as.raw(rep(1L, 32))
.r64_public_key <- "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="
.r64_program_id <- strrep("1", 64)
.r64_registry_record_hash <- strrep("2", 64)

r64_need_sodium <- function() {
  if (!nzchar(Sys.getenv("CI"))) {
    testthat::skip_if_not_installed("sodium")
  }
}

# R strings cannot hold a zero byte, and jsonlite cuts a string at one, so
# the vector's few cases with \u0000 are read with \u0001 in its place: a
# control character every SDK refuses in the same place.
r64_vector <- function(name) {
  text <- paste(readLines(testthat::test_path(name), warn = FALSE, encoding = "UTF-8"), collapse = "\n")
  jsonlite::fromJSON(gsub("\\u0000", "\\u0001", text, fixed = TRUE), simplifyVector = FALSE)
}
.r64_use <- r64_vector("sdk-data-use-vector.json")
.r64_stop <- r64_vector("sdk-account-stop-vector.json")

r64_hex <- function(h) {
  if (!nzchar(h)) return(raw(0))
  as.raw(strtoi(substring(h, seq(1, nchar(h), 2), seq(2, nchar(h), 2)), 16L))
}

r64_json <- function(value, status = 200, headers = list()) {
  httr2::response(
    status_code = status,
    headers = c(list("Content-Type" = "application/json"), headers),
    body = charToRaw(enc2utf8(as.character(jsonlite::toJSON(value, auto_unbox = TRUE, digits = 22, null = "null"))))
  )
}

r64_capture <- function(code, respond) {
  sent <- list()
  mock <- function(req) {
    body <- httr2::req_get_body(req)
    json <- if (is.null(body)) NULL else as.character(jsonlite::toJSON(body, auto_unbox = TRUE, digits = 22, null = "null"))
    sent[[length(sent) + 1]] <<- list(
      method = httr2::req_get_method(req),
      path = httr2::url_parse(httr2::req_get_url(req))$path,
      json = json,
      body = if (is.null(json)) NULL else jsonlite::fromJSON(json, simplifyVector = FALSE)
    )
    respond(req)
  }
  httr2::with_mocked_responses(mock, code)
  sent
}

r64_client <- function(signed = FALSE) {
  if (signed) {
    verdifax_client(base_url = "http://mock.invalid", api_key = "owner", signing_key = .r64_seed)
  } else {
    verdifax_client(base_url = "http://mock.invalid", api_key = "owner")
  }
}

r64_sha256 <- function(text) {
  if (is.null(text) || !nzchar(text)) "" else paste(as.character(openssl::sha256(charToRaw(enc2utf8(text)))), collapse = "")
}


# ── Data use: the shared vector ─────────────────────────────────────────────

test_that("data-use codes are the shared vector's, in purpose, basis and categories", {
  for (code in .r64_use$code$accept) {
    expect_silent(verdifax_validate_data_use(list(purpose = code, basis = code, categories = list(code))))
  }
  for (code in .r64_use$code$refuse) {
    expect_error(verdifax_validate_data_use(list(purpose = code, basis = "b")), "purpose must be a code", info = code)
    expect_error(verdifax_validate_data_use(list(purpose = "p", basis = code)), "basis must be a code", info = code)
    expect_error(verdifax_validate_data_use(list(purpose = "p", basis = "b", categories = list(code))), "categories", info = code)
  }
})

test_that("data-use references are the shared vector's", {
  for (ref in .r64_use$reference$accept) {
    expect_silent(verdifax_validate_data_use(list(purpose = "p", basis = "b", reference = ref)))
  }
  for (ref in .r64_use$reference$refuse) {
    expect_error(verdifax_validate_data_use(list(purpose = "p", basis = "b", reference = ref)), "reference must be", info = ref)
  }
})

test_that("data-use declarations are accepted and refused as the shared vector says", {
  for (case in .r64_use$declarations$accept) {
    expect_identical(verdifax_validate_data_use(case$data_use), case$data_use, info = case$name)
  }
  for (case in .r64_use$declarations$refuse) {
    expect_error(verdifax_validate_data_use(case$data_use), "data_use", info = case$name)
  }
})

test_that("policy_context$data_use is checked and sent as declared, categories always an array", {
  client <- verdifax_client(base_url = "http://mock.invalid", api_key = "k")
  declared <- list(purpose = "claims.review", basis = "contract", categories = list("claims"),
                   reference = paste0("hmac-sha256:", strrep("0", 64)))
  sent <- r64_capture(
    verdifax_attest(client, "x", .r64_program_id, "r", .r64_registry_record_hash, policy_context = list(data_use = declared)),
    function(req) r64_json(list(ok = TRUE, run_id = 7))
  )
  expect_match(sent[[1]]$json, "\"data_use\":\\{\"purpose\":\"claims.review\",\"basis\":\"contract\",\"categories\":\\[\"claims\"\\]")
  expect_identical(sent[[1]]$body$policy_context$data_use, declared)
  expect_error(
    r64_capture(verdifax_attest(client, "x", .r64_program_id, "r", .r64_registry_record_hash,
                                policy_context = list(data_use = list(purpose = "Claims", basis = "contract"))),
                function(req) stop("sent")),
    "purpose must be a code"
  )
})

test_that("the SDK's policy_context fields include data_use", {
  expect_true("data_use" %in% verdifax:::.POLICY_CONTEXT_FIELDS)
})


# ── The keyed reference ─────────────────────────────────────────────────────

test_that("hmac_sha256_reference is the shared vector's, computed locally", {
  for (case in .r64_use$hmac_reference$accept) {
    sent <- r64_capture(
      got <- verdifax_hmac_sha256_reference(r64_hex(case$key_hex), case$id),
      function(req) stop("no request is made")
    )
    expect_identical(got, case$reference, info = case$id)
    expect_length(sent, 0)
    expect_silent(verdifax_validate_data_use(list(purpose = "p", basis = "b", reference = got)))
  }
  for (case in .r64_use$hmac_reference$refuse) {
    expect_error(verdifax_hmac_sha256_reference(r64_hex(case$key_hex), case$id), info = case$name)
  }
  expect_error(verdifax_hmac_sha256_reference("not raw bytes, a string of 32 or more", "id"), "raw vector")
})


# ── The declared client ─────────────────────────────────────────────────────

test_that("client_name and client_version are attested_context fields, checked as the vector says", {
  expect_identical(tail(verdifax:::.ATTESTED_CONTEXT_FIELDS, 2), c("client_name", "client_version"))
  for (value in .r64_use$client_field$accept) {
    expect_silent(verdifax:::.attested_block(list(client_name = value, client_version = value)))
  }
  for (value in .r64_use$client_field$refuse) {
    expect_error(verdifax:::.attested_block(list(client_name = value)), "client_name must be", info = value)
    expect_error(verdifax:::.attested_block(list(client_version = value)), "client_version must be", info = value)
  }
  client <- verdifax_client(base_url = "http://mock.invalid", api_key = "k")
  sent <- r64_capture(
    verdifax_attest(client, "x", .r64_program_id, "r", .r64_registry_record_hash,
                    attested_context = list(client_name = "Claude Code", client_version = "2.9.0")),
    function(req) r64_json(list(ok = TRUE, run_id = 7))
  )
  expect_identical(sent[[1]]$body$attested_context,
                   list(client_name = "Claude Code", client_version = "2.9.0", attested = TRUE))
})


# ── Feed kinds ──────────────────────────────────────────────────────────────

test_that("the round 64 feed kinds are listed, in the vector's order, and a webhook may name them", {
  kinds <- unlist(.r64_stop$feed_kinds)
  known <- verdifax:::.SIGNAL_KINDS
  expect_identical(tail(known, length(kinds)), kinds)
  expect_identical(verdifax:::.webhook_types(kinds), as.list(kinds))
  expect_error(verdifax:::.webhook_types("account.paused"), "types must be signal kinds")
})

r64_event <- function(kind, sequence, entry) {
  list(specversion = "1.0", id = paste0("account-7/", sequence), type = paste0("com.verdifax.", kind),
       data = list(form = "verdifax.signal.v1", kind = kind, account = "account-7", sequence = sequence,
                   previous_signal_hash = strrep("0", 64), event_hash = strrep("e", 64), entry = entry))
}

test_that("a page with the round 64 kinds and an unknown kind is read unchanged", {
  events <- list(
    r64_event("account.stopped", 1, list(format = "verdifax.account-stop.v1", action = "stop")),
    r64_event("setup.changed", 2, list(format = "verdifax.setup-change.v1", setup_hash = strrep("a", 64))),
    r64_event("future.kind", 3, list(anything = TRUE))
  )
  page <- list(events = events, next_after = 3, newest = 3)
  sent <- r64_capture(got <- verdifax_get_signals(r64_client(), as_owner = TRUE), function(req) r64_json(page))
  expect_identical(sent[[1]]$path, "/account/signals")
  expect_identical(vapply(got$events, function(e) e$data$kind, character(1)), c("account.stopped", "setup.changed", "future.kind"))
  expect_identical(got$events[[3]]$data$entry, list(anything = TRUE))
})

test_that("pending_signoffs passes over the round 64 kinds, and a refused sign-off is no approval", {
  target <- list(kind = "record", run_id = 10, digest = strrep("a", 64))
  events <- list(r64_event("run.sealed", 1, list(run_id = 10, signoff_required = TRUE, setup_hash = strrep("b", 64))))
  seq <- 2
  for (kind in unlist(.r64_stop$feed_kinds)) {
    entry <- if (kind == "signoff.refused") list(target = target, decision = "approve", reason_code = "ACCOUNT_STOPPED") else list()
    events[[length(events) + 1]] <- r64_event(kind, seq, entry)
    seq <- seq + 1
  }
  expect_identical(verdifax_pending_signoffs(events), 10L)
  events[[length(events) + 1]] <- r64_event("signoff.recorded", seq, list(target = target, decision = "approve"))
  expect_identical(verdifax_pending_signoffs(events), integer(0))
})


# ── The stop subject: the shared vector ─────────────────────────────────────

r64_subject_args <- function(case) case[c("action", "key_id", "signoffs", "webhooks", "lifts_sequence", "reason")]

test_that("account_stop_subject is the shared vector's", {
  for (case in .r64_stop$subjects) {
    expect_identical(do.call(verdifax_account_stop_subject, r64_subject_args(case)), case$subject, info = case$name)
  }
  for (case in .r64_stop$subject_refuse) {
    expect_error(do.call(verdifax_account_stop_subject, r64_subject_args(case)), info = case$name)
  }
})

test_that("the stop and resume preimages are the shared vector's", {
  expect_identical(.r64_stop$changes, list(stop = "account.stopped", resume = "account.resumed"))
  expect_identical(as.list(verdifax:::.STOP_CHANGES), .r64_stop$changes)
  for (case in .r64_stop$signatures$cases) {
    preimage <- verdifax_owner_change_preimage(case$account, case$change, case$subject, case$signed_at, case$nonce)
    expect_identical(paste(as.character(preimage), collapse = ""), case$preimage_hex, info = case$name)
  }
})

test_that("the stop and resume signatures are the shared vector's", {
  r64_need_sodium()
  signer <- verdifax:::.request_signer(r64_hex(.r64_stop$signatures$seed_hex))
  expect_identical(verdifax:::.base64(signer$public_key), .r64_stop$signatures$public_key)
  for (case in .r64_stop$signatures$cases) {
    signature <- verdifax:::.owner_signature(signer, case$account, case$change, case$subject,
                                             signed_at = case$signed_at, nonce = case$nonce)
    expect_identical(signature$signature, case$signature, info = case$name)
  }
})


# ── The stop routes ─────────────────────────────────────────────────────────

# A server that seals what it is sent, as the orchestrator does: a stop by
# the owner key (key 12), a member's unsigned stop, a resume, and the admin
# routes. `tamper` changes the sealed record first; `owners` is the key list.
r64_stop_server <- function(tamper = identity, owners = list(list(id = 12, owner = TRUE, revoked = FALSE),
                                                                list(id = 13, owner = FALSE, revoked = FALSE)),
                            holds = list(list(holder = "owner", stop_sequence = 41, stopped_at = "2026-11-18T12:00:00Z",
                                              scope = list(signoffs = "accept", webhooks = "continue")))) {
  function(req) {
    method <- httr2::req_get_method(req)
    path <- httr2::url_parse(httr2::req_get_url(req))$path
    body <- httr2::req_get_body(req)
    if (method == "GET" && path == "/account") return(r64_json(list(ok = TRUE, account_id = "account-7", id = 7)))
    if (method == "GET" && path == "/account/keys") return(r64_json(list(ok = TRUE, account_id = "account-7", keys = owners)))
    if (method == "GET" && path == "/account/stop") {
      return(r64_json(list(ok = TRUE, account_id = "account-7", stopped = length(holds) > 0, holds = holds,
                           verdifax_stop = "allowed", runs_in_progress = 0)))
    }
    admin <- grepl("^/admin/accounts/[0-9]+/(stop|resume)$", path)
    action <- if (grepl("stop$", path)) "stop" else "resume"
    if (method == "POST" && (path %in% c("/account/stop", "/account/resume") || admin)) {
      record <- list(format = "verdifax.account-stop.v1", action = action,
                     decided_by = if (admin) "verdifax_admin" else "owner")
      if (!admin) record$key_id <- 12
      if (action == "stop") record$scope <- list(signoffs = body$signoffs %||% "accept", webhooks = body$webhooks %||% "continue")
      if (!is.null(body$reason)) record$reason_sha256 <- r64_sha256(body$reason)
      record$runs_in_progress <- 0
      if (action == "resume") record$lifts_sequence <- body$lifts_sequence %||% 41
      if (!is.null(body$owner_signature)) {
        record$owner_signature <- c(list(public_key = .r64_public_key), body$owner_signature)
      } else if (!admin) {
        record$unsigned <- "unsigned: the server's word that this account's key asked for the stop; no request-key signature came with it"
      }
      record$changed_at <- "2026-11-18T12:00:01Z"
      record$signal <- list(account = "account-7", sequence = 41)
      record$account_stop_hash <- strrep("c", 64)
      return(r64_json(list(ok = TRUE, account_id = "account-7", stopped = action == "stop", holds = list(),
                           account_stop = tamper(record))))
    }
    r64_json(list(ok = FALSE, error = "not found"), 404)
  }
}

test_that("an unsigned stop sends the scope and reason and no signature, and reads nothing first", {
  sent <- r64_capture(
    result <- verdifax_stop_account(r64_client(), signoffs = "refuse", webhooks = "pause", reason = "incident 42", unsigned = TRUE),
    r64_stop_server()
  )
  expect_length(sent, 1)
  expect_identical(sent[[1]]$method, "POST")
  expect_identical(sent[[1]]$path, "/account/stop")
  expect_identical(sent[[1]]$body, list(signoffs = "refuse", webhooks = "pause", reason = "incident 42"))
  expect_identical(result$account_stop$reason_sha256, r64_sha256("incident 42"))
  sent <- r64_capture(verdifax_stop_account(r64_client(), unsigned = TRUE), r64_stop_server())
  expect_identical(sent[[1]]$json, "{\"signoffs\":\"accept\",\"webhooks\":\"continue\"}")
})

test_that("a stop record that does not carry what was sent stops the call", {
  tampers <- list(
    function(r) { r$decided_by <- "verdifax_admin"; r },
    function(r) { r$action <- "resume"; r },
    function(r) { r$scope$signoffs <- "accept"; r },
    function(r) { r$scope$webhooks <- "continue"; r },
    function(r) { r$reason_sha256 <- strrep("0", 64); r },
    function(r) { r$unsigned <- NULL; r },
    function(r) { r$owner_signature <- list(signature = "x"); r },
    function(r) NULL
  )
  for (tamper in tampers) {
    expect_error(
      r64_capture(verdifax_stop_account(r64_client(), signoffs = "refuse", webhooks = "pause", reason = "r", unsigned = TRUE),
                  r64_stop_server(tamper)),
      "does not carry"
    )
  }
})

test_that("stop and resume refuse bad input before sending", {
  refuse <- function(code, pattern) {
    expect_error(r64_capture(code, function(req) stop("sent")), pattern)
  }
  refuse(verdifax_stop_account(r64_client(), signoffs = "deny", unsigned = TRUE), "signoffs must be")
  refuse(verdifax_stop_account(r64_client(), webhooks = "stop", unsigned = TRUE), "webhooks must be")
  refuse(verdifax_stop_account(r64_client(), reason = strrep("é", 501), unsigned = TRUE), "reason must be")
  refuse(verdifax_stop_account(r64_client(), unsigned = NA), "unsigned must be")
  refuse(verdifax_stop_account(r64_client()), "signed stop needs a client with signing_key")
  refuse(verdifax_resume_account(r64_client()), "must be signed by the owner key's request key")
  refuse(verdifax_resume_account(r64_client(), lifts_sequence = 0), "lifts_sequence must be")
  refuse(verdifax_admin_stop_account(r64_client(), 0), "account_id must be")
  refuse(verdifax_admin_resume_account(r64_client(), 7, lifts_sequence = -1), "lifts_sequence must be")
})

test_that("a signed stop reads the account and the owner key, then signs the vector's subject", {
  r64_need_sodium()
  sent <- r64_capture(
    result <- verdifax_stop_account(r64_client(TRUE), signoffs = "refuse", webhooks = "pause", reason = "incident 42"),
    r64_stop_server()
  )
  expect_identical(vapply(sent, function(s) paste(s$method, s$path), character(1)),
                   c("GET /account", "GET /account/keys", "POST /account/stop"))
  signature <- sent[[3]]$body$owner_signature
  subject <- .r64_stop$subjects[[2]]$subject
  fields <- lapply(list("verdifax.owner-change-signature.v1", "account-7", "account.stopped", subject,
                        signature$signed_at, signature$nonce), function(t) charToRaw(enc2utf8(t)))
  signed <- Reduce(function(a, b) c(a, as.raw(0), b), fields)
  expect_true(sodium::sig_verify(signed, jsonlite::base64_dec(signature$signature), jsonlite::base64_dec(.r64_public_key)))
  expect_identical(result$account_stop$key_id, 12L)
  expect_error(
    r64_capture(verdifax_stop_account(r64_client(TRUE)), r64_stop_server(function(r) { r$key_id <- 13; r })),
    "does not carry"
  )
  for (tamper in list(function(r) { r$owner_signature$nonce <- strrep("1", 32); r },
                      function(r) { r$owner_signature$public_key <- "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="; r },
                      function(r) { r$owner_signature <- NULL; r })) {
    expect_error(r64_capture(verdifax_stop_account(r64_client(TRUE)), r64_stop_server(tamper)), "does not carry")
  }
  expect_error(
    r64_capture(verdifax_stop_account(r64_client(TRUE)),
                r64_stop_server(owners = list(list(id = 12, owner = TRUE, revoked = FALSE), list(id = 14, owner = TRUE, revoked = FALSE)))),
    "exactly one active owner key"
  )
  sent <- r64_capture(verdifax_stop_account(r64_client(TRUE), key_id = 12, account_id = "account-7"), r64_stop_server())
  expect_identical(vapply(sent, function(s) s$path, character(1)), "/account/stop")
  # A revoked owner key is passed over: key 12 is the owner key in force.
  sent <- r64_capture(
    verdifax_stop_account(r64_client(TRUE), account_id = "account-7"),
    r64_stop_server(owners = list(list(id = 11, owner = TRUE, revoked = TRUE), list(id = 12, owner = TRUE, revoked = FALSE)))
  )
  expect_identical(sent[[2]]$path, "/account/stop")
})

test_that("a resume reads the owner's stop, then signs the place it lifts", {
  r64_need_sodium()
  sent <- r64_capture(result <- verdifax_resume_account(r64_client(TRUE), reason = "fixed"), r64_stop_server())
  expect_identical(vapply(sent, function(s) paste(s$method, s$path), character(1)),
                   c("GET /account/stop", "GET /account", "GET /account/keys", "POST /account/resume"))
  expect_identical(sent[[4]]$body$lifts_sequence, 41L)
  expect_identical(sent[[4]]$body$reason, "fixed")
  signature <- sent[[4]]$body$owner_signature
  fields <- lapply(list("verdifax.owner-change-signature.v1", "account-7", "account.resumed", .r64_stop$subjects[[5]]$subject,
                        signature$signed_at, signature$nonce), function(t) charToRaw(enc2utf8(t)))
  signed <- Reduce(function(a, b) c(a, as.raw(0), b), fields)
  expect_true(sodium::sig_verify(signed, jsonlite::base64_dec(signature$signature), jsonlite::base64_dec(.r64_public_key)))
  expect_error(
    r64_capture(verdifax_resume_account(r64_client(TRUE), lifts_sequence = 41, key_id = 12, account_id = "account-7"),
                r64_stop_server(function(r) { r$lifts_sequence <- 40; r })),
    "does not carry"
  )
  expect_error(r64_capture(verdifax_resume_account(r64_client(TRUE)), r64_stop_server(holds = list())), "no owner stop stands")
})

test_that("get_account_stop reads GET /account/stop", {
  sent <- r64_capture(result <- verdifax_get_account_stop(r64_client()), r64_stop_server())
  expect_identical(sent[[1]]$path, "/account/stop")
  expect_identical(result$holds[[1]]$stop_sequence, 41L)
})

test_that("the admin stop and resume send Verdifax's own stop and check its record", {
  sent <- r64_capture(verdifax_admin_stop_account(r64_client(), 7, signoffs = "refuse", reason = "abuse"), r64_stop_server())
  expect_identical(sent[[1]]$path, "/admin/accounts/7/stop")
  expect_identical(sent[[1]]$body, list(signoffs = "refuse", webhooks = "continue", reason = "abuse"))
  sent <- r64_capture(verdifax_admin_resume_account(r64_client(), 7), r64_stop_server())
  expect_identical(sent[[1]]$path, "/admin/accounts/7/resume")
  expect_null(sent[[1]]$body)
  sent <- r64_capture(verdifax_admin_resume_account(r64_client(), 7, lifts_sequence = 41), r64_stop_server())
  expect_identical(sent[[1]]$body, list(lifts_sequence = 41L))
  expect_error(r64_capture(verdifax_admin_stop_account(r64_client(), 7), r64_stop_server(function(r) { r$decided_by <- "owner"; r })),
               "does not carry")
  expect_error(r64_capture(verdifax_admin_stop_account(r64_client(), 7),
                           r64_stop_server(function(r) { r$owner_signature <- list(signature = "x"); r })), "does not carry")
  expect_error(r64_capture(verdifax_admin_resume_account(r64_client(), 7, lifts_sequence = 41),
                           r64_stop_server(function(r) { r$lifts_sequence <- 40; r })), "does not carry")
})


# ── The owner's verdifax-stop setting ───────────────────────────────────────

test_that("verdifax-stop is an owner setting that signs setting.verdifax_stop", {
  expect_identical(verdifax:::.OWNER_SETTING_CHANGES[[.r64_stop$setting$route]], .r64_stop$setting$change)
  # Without a signing key the setting is accepted and only the signature is missing.
  expect_error(verdifax_set_account_setting(r64_client(), "verdifax-stop", "blocked"), "must be signed by the owner key's request key")
  expect_error(verdifax_set_account_setting(r64_client(), "verdifax-stops", "blocked"), "setting must be")
})

test_that("set_account_setting signs verdifax-stop over setting.verdifax_stop", {
  r64_need_sodium()
  respond <- function(req) {
    path <- httr2::url_parse(httr2::req_get_url(req))$path
    body <- httr2::req_get_body(req)
    if (path == "/account") return(r64_json(list(ok = TRUE, account_id = "account-7")))
    r64_json(list(ok = TRUE, setting = "verdifax-stop", value = body$value, account_change = list(
      format = "verdifax.account-change.v1", action = "setting.verdifax_stop", decided_by = "owner", value = body$value,
      owner_signature = c(list(public_key = .r64_public_key), body$owner_signature))))
  }
  sent <- r64_capture(verdifax_set_account_setting(r64_client(TRUE), "verdifax-stop", "blocked"), respond)
  expect_identical(sent[[2]]$path, "/account/settings/verdifax-stop")
  signature <- sent[[2]]$body$owner_signature
  fields <- lapply(list("verdifax.owner-change-signature.v1", "account-7", "setting.verdifax_stop", "blocked",
                        signature$signed_at, signature$nonce), function(t) charToRaw(enc2utf8(t)))
  signed <- Reduce(function(a, b) c(a, as.raw(0), b), fields)
  expect_true(sodium::sig_verify(signed, jsonlite::base64_dec(signature$signature), jsonlite::base64_dec(.r64_public_key)))
})

test_that("set_account_setting signs owner-reads over setting.owner_reads", {
  r64_need_sodium()
  respond <- function(req) {
    path <- httr2::url_parse(httr2::req_get_url(req))$path
    body <- httr2::req_get_body(req)
    if (path == "/account") return(r64_json(list(ok = TRUE, account_id = "account-7")))
    r64_json(list(ok = TRUE, setting = "owner-reads", value = body$value, account_change = list(
      format = "verdifax.account-change.v1", action = "setting.owner_reads", decided_by = "owner", value = body$value,
      owner_signature = c(list(public_key = .r64_public_key), body$owner_signature))))
  }
  sent <- r64_capture(verdifax_set_account_setting(r64_client(TRUE), "owner-reads", "blocked"), respond)
  expect_identical(sent[[2]]$path, "/account/settings/owner-reads")
  signature <- sent[[2]]$body$owner_signature
  fields <- lapply(list("verdifax.owner-change-signature.v1", "account-7", "setting.owner_reads", "blocked",
                        signature$signed_at, signature$nonce), function(t) charToRaw(enc2utf8(t)))
  signed <- Reduce(function(a, b) c(a, as.raw(0), b), fields)
  expect_true(sodium::sig_verify(signed, jsonlite::base64_dec(signature$signature), jsonlite::base64_dec(.r64_public_key)))
})

test_that("set_account_setting signs skip-gaps-after-clean-handoff over setting.skip_gaps_after_clean_handoff", {
  r64_need_sodium()
  respond <- function(req) {
    path <- httr2::url_parse(httr2::req_get_url(req))$path
    body <- httr2::req_get_body(req)
    if (path == "/account") return(r64_json(list(ok = TRUE, account_id = "account-7")))
    r64_json(list(ok = TRUE, setting = "skip-gaps-after-clean-handoff", value = body$value, account_change = list(
      format = "verdifax.account-change.v1", action = "setting.skip_gaps_after_clean_handoff", decided_by = "owner", value = body$value,
      owner_signature = c(list(public_key = .r64_public_key), body$owner_signature))))
  }
  for (value in c("allowed", "blocked")) {
    sent <- r64_capture(verdifax_set_account_setting(r64_client(TRUE), "skip-gaps-after-clean-handoff", value), respond)
    expect_identical(sent[[2]]$path, "/account/settings/skip-gaps-after-clean-handoff")
    signature <- sent[[2]]$body$owner_signature
    fields <- lapply(list("verdifax.owner-change-signature.v1", "account-7", "setting.skip_gaps_after_clean_handoff", value,
                          signature$signed_at, signature$nonce), function(t) charToRaw(enc2utf8(t)))
    signed <- Reduce(function(a, b) c(a, as.raw(0), b), fields)
    expect_true(sodium::sig_verify(signed, jsonlite::base64_dec(signature$signature), jsonlite::base64_dec(.r64_public_key)))
  }
  expect_error(verdifax_set_account_setting(r64_client(TRUE), "skip-gaps-after-clean-handoff", "required", account_id = "account-7"))
})

test_that("set_account_setting signs hardware over setting.hardware with each hardware value", {
  r64_need_sodium()
  respond <- function(req) {
    path <- httr2::url_parse(httr2::req_get_url(req))$path
    body <- httr2::req_get_body(req)
    if (path == "/account") return(r64_json(list(ok = TRUE, account_id = "account-7")))
    r64_json(list(ok = TRUE, setting = "hardware", value = body$value, account_change = list(
      format = "verdifax.account-change.v1", action = "setting.hardware", decided_by = "owner", value = body$value,
      owner_signature = c(list(public_key = .r64_public_key), body$owner_signature))))
  }
  for (value in c("required", "not_required", "required:aws-sev-snp")) {
    sent <- r64_capture(verdifax_set_account_setting(r64_client(TRUE), "hardware", value), respond)
    expect_identical(sent[[2]]$path, "/account/settings/hardware")
    signature <- sent[[2]]$body$owner_signature
    fields <- lapply(list("verdifax.owner-change-signature.v1", "account-7", "setting.hardware", value,
                          signature$signed_at, signature$nonce), function(t) charToRaw(enc2utf8(t)))
    signed <- Reduce(function(a, b) c(a, as.raw(0), b), fields)
    expect_true(sodium::sig_verify(signed, jsonlite::base64_dec(signature$signature), jsonlite::base64_dec(.r64_public_key)))
  }
})

test_that("set_account_setting refuses a hardware value the server refuses before sending", {
  for (value in list("allowed", "blocked", "", "Required", "required:", "required:gcp", "required:aws-sev-snp,",
                     "required:aws-sev-snp,aws-sev-snp", "not_required:aws-sev-snp", NA_character_, 1, c("required", "required"))) {
    expect_error(verdifax_set_account_setting(r64_client(TRUE), "hardware", value, account_id = "account-7"),
                 "hardware value must be")
  }
  expect_error(verdifax_set_account_setting(r64_client(TRUE), "owner-reads", "required", account_id = "account-7"),
               "value must be")
})

# ── A sign-off refused during a stop ────────────────────────────────────────

.r64_signoff_body <- list(previous_signoff_hash = strrep("0", 64),
                          target = list(kind = "record", run_id = 10, digest = strrep("a", 64)),
                          decision = "approve", approver_key = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=",
                          signature = "c2lnbmF0dXJl", signed_at = "2026-11-18T12:00:00Z", nonce = strrep("0f", 16))

r64_refusal <- function(body = .r64_signoff_body) {
  c(list(format = "verdifax.signoff-refusal.v1", chain_id = "account-7"), body[c("previous_signoff_hash", "target", "decision",
    "approver_key")], list(approver_id = 3), body[c("signature", "signed_at", "nonce")],
    list(stop_sequence = 41, reason_code = "ACCOUNT_STOPPED", refused_at = "2026-11-18T12:00:01Z",
         signal = list(account = "account-7", sequence = 42), signoff_refusal_hash = strrep("d", 64)))
}

test_that("a sign-off refused during a stop stops with verdifax_signoff_refused holding the sealed refusal", {
  answer <- list(ok = FALSE, error = "the account is stopped", error_code = "ACCOUNT_STOPPED",
                 signoff_refusal = r64_refusal(), record_hash = strrep("d", 64))
  sent <- r64_capture(
    error <- tryCatch(verdifax:::.send_signoff(r64_client(), "/signoffs", .r64_signoff_body), error = function(e) e),
    function(req) r64_json(answer, 409)
  )
  expect_identical(sent[[1]]$path, "/signoffs")
  expect_s3_class(error, "verdifax_signoff_refused")
  expect_s3_class(error, "httr2_http_409")
  expect_identical(error$record_hash, strrep("d", 64))
  expect_identical(error$signoff_refusal$stop_sequence, 41L)
  expect_identical(error$signoff_refusal$signature, .r64_signoff_body$signature)
})

test_that("a refusal that does not keep the sign-off sent, or another 409, is not a sign-off refusal", {
  other <- r64_refusal()
  other$signature <- "b3RoZXI="
  error <- NULL
  r64_capture(
    error <- tryCatch(verdifax:::.send_signoff(r64_client(), "/account/signoffs", .r64_signoff_body), error = function(e) e),
    function(req) r64_json(list(ok = FALSE, error_code = "ACCOUNT_STOPPED", signoff_refusal = other), 409)
  )
  expect_false(inherits(error, "verdifax_signoff_refused"))
  expect_match(conditionMessage(error), "does not keep the signature")
  r64_capture(
    error <- tryCatch(verdifax:::.send_signoff(r64_client(), "/signoffs", .r64_signoff_body), error = function(e) e),
    function(req) r64_json(list(ok = FALSE, error = "the chain moved"), 409)
  )
  expect_s3_class(error, "httr2_http_409")
  expect_false(inherits(error, "verdifax_signoff_refused"))
  r64_capture(
    error <- tryCatch(verdifax:::.send_signoff(r64_client(), "/signoffs", .r64_signoff_body), error = function(e) e),
    function(req) r64_json(list(ok = FALSE, error_code = "OTHER", signoff_refusal = r64_refusal()), 409)
  )
  expect_s3_class(error, "httr2_http_409")
  expect_false(inherits(error, "verdifax_signoff_refused"))
  r64_capture(
    result <- verdifax:::.send_signoff(r64_client(), "/signoffs", .r64_signoff_body),
    function(req) r64_json(list(ok = TRUE, signoff = list(signature = "c2lnbmF0dXJl")))
  )
  expect_identical(result$signoff$signature, "c2lnbmF0dXJl")
})


# ── The tool allowlist ──────────────────────────────────────────────────────

test_that("the grantable tools and the names never granted are the shared vector's", {
  expect_identical(verdifax:::.AGENT_TOOLS, unlist(.r64_stop$tools))
  expect_identical(verdifax:::.STOP_PERMISSION, .r64_stop$stop_permission)
  expect_setequal(verdifax:::.NEVER_GRANTED, unlist(.r64_stop$never_granted))
})

test_that("create_account_key sends an allowlist as given and checks the sealed, sorted one", {
  for (case in .r64_stop$allowlists$accept) {
    respond <- function(req) {
      body <- httr2::req_get_body(req)
      r64_json(list(ok = TRUE, id = 21, name = body$name, owner = FALSE, secret = "s",
                    allowed_tools = as.list(sort(unlist(body$allowed_tools), method = "radix"))))
    }
    sent <- r64_capture(result <- verdifax_create_account_key(r64_client(), "agent", allowed_tools = unlist(case$allowed_tools)), respond)
    expect_identical(sent[[1]]$path, "/account/keys")
    expect_identical(sent[[1]]$body$allowed_tools, case$allowed_tools)
    expect_identical(result$allowed_tools, case$sealed)
    expect_error(
      r64_capture(verdifax_create_account_key(r64_client(), "agent", allowed_tools = unlist(case$allowed_tools)),
                  function(req) r64_json(list(ok = TRUE, id = 21, allowed_tools = list("verify_feed", "zzz")))),
      "another allowed_tools"
    )
  }
  sent <- r64_capture(verdifax_create_account_key(r64_client(), "agent", allowed_tools = list("get_record")),
                      function(req) r64_json(list(ok = TRUE, id = 21, allowed_tools = list("get_record"))))
  expect_identical(sent[[1]]$json, "{\"name\":\"agent\",\"allowed_tools\":[\"get_record\"]}")
  sent <- r64_capture(verdifax_create_account_key(r64_client(), "plain"), function(req) r64_json(list(ok = TRUE, id = 22)))
  expect_identical(sent[[1]]$json, "{\"name\":\"plain\"}")
})

test_that("create_account_key refuses an allowlist the server cannot grant, before sending", {
  for (case in .r64_stop$allowlists$refuse) {
    expect_error(
      r64_capture(verdifax_create_account_key(r64_client(), "agent", allowed_tools = unlist(case$allowed_tools) %||% character(0)),
                  function(req) stop("sent")),
      "allowed_tools", info = case$name
    )
  }
  expect_error(verdifax_create_account_key(r64_client(), "agent", allowed_tools = "owner"), "can never be granted")
})

test_that("get_allowed_tools reads the header of GET /stats as the vector says", {
  for (case in .r64_stop$allowed_tools_header) {
    headers <- if (is.null(case$header)) list() else list("X-Verdifax-Allowed-Tools" = case$header)
    sent <- r64_capture(got <- verdifax_get_allowed_tools(r64_client()),
                        function(req) r64_json(list(ok = TRUE, total_runs = 0), headers = headers))
    expect_identical(sent[[1]]$path, "/stats")
    expect_identical(got, if (is.null(case$allowed_tools)) NULL else unlist(case$allowed_tools))
  }
  expect_error(r64_capture(verdifax_get_allowed_tools(r64_client()), function(req) r64_json(list(ok = FALSE, error = "no"), 401)))
})

test_that("sign_off raises the sign-off refusal for the attempt it signed", {
  r64_need_sodium()
  approver <- as.raw(rep(2L, 32))
  respond <- function(req) {
    path <- httr2::url_parse(httr2::req_get_url(req))$path
    if (httr2::req_get_method(req) == "GET") {
      return(r64_json(list(ok = TRUE, chain_id = "account-7", newest_signoff_hash = strrep("0", 64))))
    }
    body <- httr2::req_get_body(req)
    r64_json(list(ok = FALSE, error = "the account is stopped", error_code = "ACCOUNT_STOPPED",
                  signoff_refusal = r64_refusal(body), record_hash = strrep("d", 64)), 409)
  }
  target <- list(kind = "record", run_id = 10, digest = strrep("a", 64))
  sent <- r64_capture(
    error <- tryCatch(verdifax_sign_off(r64_client(), target, "approve", approver), error = function(e) e),
    respond
  )
  expect_identical(sent[[2]]$path, "/signoffs")
  expect_s3_class(error, "verdifax_signoff_refused")
  expect_identical(error$signoff_refusal$signature, sent[[2]]$body$signature)
  expect_identical(error$record_hash, strrep("d", 64))
})

# ── The account's own program list (SDK 1.22.0) ──────────────────────────────

.prog_id <- strrep("a", 64)
.prog_hash <- strrep("c", 64)

# The server's record hash, written out independently of the SDK.
prog_written_out <- function(fields, routes) {
  all <- c(fields, sort(routes, method = "radix"))
  text <- paste0("program.registry.v1.", paste0(nchar(all, type = "bytes"), ":", all, collapse = ""))
  paste(as.character(openssl::sha256(charToRaw(enc2utf8(text)))), collapse = "")
}

prog_owner_verifies <- function(signature, change, subject) {
  fields <- lapply(list("verdifax.owner-change-signature.v1", "account-7", change, subject,
                        signature$signed_at, signature$nonce), function(t) charToRaw(enc2utf8(t)))
  signed <- Reduce(function(a, b) c(a, as.raw(0), b), fields)
  sodium::sig_verify(signed, jsonlite::base64_dec(signature$signature), jsonlite::base64_dec(.r64_public_key))
}

prog_server <- function(already = FALSE, tamper = "") {
  function(req) {
    path <- httr2::url_parse(httr2::req_get_url(req))$path
    body <- httr2::req_get_body(req)
    if (path == "/account") return(r64_json(list(ok = TRUE, account_id = "account-7")))
    seal <- function(action, value) list(format = "verdifax.account-change.v1", action = action, decided_by = "owner",
                                         value = value, owner_signature = c(list(public_key = .r64_public_key), body$owner_signature))
    if (path == "/account/programs" && httr2::req_get_method(req) == "GET") {
      return(r64_json(list(ok = TRUE, count = 0, records = list(), program_check = list(value = "required", source = "default"))))
    }
    if (path == "/account/programs") {
      hash <- prog_written_out(c(body$program_id, body$program_version, body$program_hash, body$hardware_class), unlist(body$routes))
      record <- list(program_id = body$program_id, record_hash = if (tamper == "hash") strrep("f", 64) else hash, status = "active")
      change <- if (already) NULL else seal("program.registered", if (tamper == "value") strrep("e", 64) else hash)
      return(r64_json(list(ok = TRUE, record = record, account_change = change)))
    }
    if (path == "/account/programs/revoke") {
      return(r64_json(list(ok = TRUE, record_hash = body$record_hash, revoked = TRUE,
                           account_change = seal(if (tamper == "action") "program.registered" else "program.revoked", body$record_hash))))
    }
    r64_json(list(error = "not found"), status = 404)
  }
}

test_that("verdifax_program_record_hash is the server's", {
  # Computed with the orchestrator's registry.RecordHash (Go).
  expect_identical(verdifax_program_record_hash(.prog_id, "1.0.0", .prog_hash, "NONE_DEVELOPMENT", "route-signed"),
                   "3593636109f897d53d9b51174a4650731ba8014bb9f68151c728359edd0c463e")
  expect_identical(verdifax_program_record_hash(.prog_id, "2.0.0-\u00e9", .prog_hash, "SEV_SNP_VM", c("route-z", "route-a")),
                   "46c3d950d6e644a537ea8c07f3e4eb88bb21c97333e532650bd668048aa225e3")
  expect_identical(prog_written_out(c(.prog_id, "2.0.0-\u00e9", .prog_hash, "SEV_SNP_VM"), c("route-z", "route-a")),
                   "46c3d950d6e644a537ea8c07f3e4eb88bb21c97333e532650bd668048aa225e3")
})

test_that("register_account_program signs the record hash and checks the seal", {
  r64_need_sodium()
  want <- prog_written_out(c(.prog_id, "1.0.0", .prog_hash, "SEV_SNP_VM"), c("route-a", "route-b"))
  sent <- r64_capture(verdifax_register_account_program(r64_client(TRUE), .prog_id, "1.0.0", .prog_hash, "SEV_SNP_VM",
                                                         c("route-b", "route-a")), prog_server())
  expect_identical(sent[[2]]$path, "/account/programs")
  expect_identical(names(sent[[2]]$body), c("program_id", "program_version", "program_hash", "hardware_class", "routes", "owner_signature"))
  expect_true(prog_owner_verifies(sent[[2]]$body$owner_signature, "program.registered", want))
  # One route is still sent as a list.
  one <- r64_capture(verdifax_register_account_program(r64_client(TRUE), .prog_id, "1.0.0", .prog_hash, "SEV_SNP_VM", "route-a"),
                     prog_server())
  expect_match(one[[2]]$json, "\"routes\":\\[\"route-a\"\\]")
  out <- NULL
  r64_capture(out <- verdifax_register_account_program(r64_client(TRUE), .prog_id, "1.0.0", .prog_hash, "SEV_SNP_VM", "route-a"),
              prog_server(already = TRUE))
  expect_null(out$account_change)
  for (tamper in c("hash", "value")) {
    expect_error(r64_capture(verdifax_register_account_program(r64_client(TRUE), .prog_id, "1.0.0", .prog_hash, "SEV_SNP_VM", "route-a"),
                             prog_server(tamper = tamper)))
  }
})

test_that("register_account_program refuses a bad record before sending", {
  bad <- list(
    list(program_id = toupper(.prog_id)), list(program_hash = substr(.prog_hash, 1, 63)),
    list(program_version = ""), list(program_version = strrep("v", 65)), list(hardware_class = "SGX"),
    list(routes = character(0)), list(routes = c("r", "r")), list(routes = strrep("r", 201)),
    list(routes = paste0("r", 1:257)), list(routes = "")
  )
  for (over in bad) {
    args <- modifyList(list(client = r64_client(FALSE), program_id = .prog_id, program_version = "1.0.0", program_hash = .prog_hash,
                            hardware_class = "SEV_SNP_VM", routes = "route-a", account_id = "account-7"), over)
    expect_error(do.call(verdifax_register_account_program, args), "program_id|program_hash|program_version|hardware_class|route")
  }
  expect_error(verdifax_register_account_program(r64_client(FALSE), .prog_id, "1.0.0", .prog_hash, "SEV_SNP_VM", "route-a",
                                                 account_id = "account-7"), "signing_key|request key")
})

test_that("revoke_account_program signs the record hash and checks the seal", {
  r64_need_sodium()
  hash <- strrep("d", 64)
  sent <- r64_capture(verdifax_revoke_account_program(r64_client(TRUE), hash), prog_server())
  expect_identical(names(sent[[2]]$body), c("record_hash", "owner_signature"))
  expect_true(prog_owner_verifies(sent[[2]]$body$owner_signature, "program.revoked", hash))
  expect_error(r64_capture(verdifax_revoke_account_program(r64_client(TRUE), hash), prog_server(tamper = "action")))
  expect_error(verdifax_revoke_account_program(r64_client(TRUE), "nothex"), "record_hash")
})

test_that("list_account_programs reads the records and the check", {
  out <- NULL
  r64_capture(out <- verdifax_list_account_programs(r64_client(FALSE)), prog_server())
  expect_identical(out$program_check$value, "required")
})

test_that("set_account_setting signs program-check over setting.program_check", {
  r64_need_sodium()
  respond <- function(req) {
    path <- httr2::url_parse(httr2::req_get_url(req))$path
    body <- httr2::req_get_body(req)
    if (path == "/account") return(r64_json(list(ok = TRUE, account_id = "account-7")))
    r64_json(list(ok = TRUE, setting = "program-check", value = body$value, account_change = list(
      format = "verdifax.account-change.v1", action = "setting.program_check", decided_by = "owner", value = body$value,
      owner_signature = c(list(public_key = .r64_public_key), body$owner_signature))))
  }
  for (value in c("required", "not_required")) {
    sent <- r64_capture(verdifax_set_account_setting(r64_client(TRUE), "program-check", value), respond)
    expect_identical(sent[[2]]$path, "/account/settings/program-check")
    expect_true(prog_owner_verifies(sent[[2]]$body$owner_signature, "setting.program_check", value))
  }
  expect_error(verdifax_set_account_setting(r64_client(TRUE), "program-check", "blocked", account_id = "account-7"))
})
