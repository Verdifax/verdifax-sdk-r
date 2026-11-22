# Round 64, part 2: the board summary, the response-time report and the rule
# in force. The shared vectors sdk-board-summary-vector.json (answers built by
# the server's own code) and sdk-rule-in-force-vector.json hold the four SDKs
# to the same answers. Requests are captured by a mock, so nothing reaches
# the network. The SDK fetches the documents and never recounts them.

r64b_vector <- function(name) {
  text <- paste(readLines(testthat::test_path(name), warn = FALSE, encoding = "UTF-8"), collapse = "\n")
  jsonlite::fromJSON(text, simplifyVector = FALSE)
}
.r64b_board <- r64b_vector("sdk-board-summary-vector.json")
.r64b_rule <- r64b_vector("sdk-rule-in-force-vector.json")

r64b_text <- function(value) {
  as.character(jsonlite::toJSON(value, auto_unbox = TRUE, digits = NA, null = "null"))
}

r64b_response <- function(value, status = 200, type = "application/json") {
  body <- if (is.raw(value)) value else if (is.character(value)) charToRaw(enc2utf8(value)) else charToRaw(enc2utf8(r64b_text(value)))
  httr2::response(status_code = status, headers = list("Content-Type" = type), body = body)
}

r64b_capture <- function(code, respond) {
  sent <- list()
  mock <- function(req) {
    body <- httr2::req_get_body(req)
    url <- httr2::url_parse(httr2::req_get_url(req))
    sent[[length(sent) + 1]] <<- list(
      method = httr2::req_get_method(req),
      path = url$path,
      query = url$query,
      body = if (is.null(body)) NULL else jsonlite::fromJSON(r64b_text(body), simplifyVector = FALSE)
    )
    respond(req)
  }
  httr2::with_mocked_responses(mock, code)
  sent
}

r64b_client <- function() verdifax_client(base_url = "http://mock.invalid", api_key = "owner")


# ── The board summary routes ────────────────────────────────────────────────

test_that("a summary is asked for with exactly from and to, and the sealed answer is returned", {
  client <- r64b_client()
  for (case in list(list(status = 201, answer = .r64b_board$create_answer),
                    list(status = 200, answer = .r64b_board$reused_answer))) {
    got <- NULL
    sent <- r64b_capture(
      got <- verdifax_create_summary(client, "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z"),
      function(req) r64b_response(case$answer, case$status)
    )
    expect_equal(sent[[1]]$method, "POST")
    expect_equal(sent[[1]]$path, "/account/summaries")
    expect_equal(sent[[1]]$body, list(from = "2026-11-01T00:00:00Z", to = "2026-11-02T00:00:00Z"))
    expect_equal(got$summary$summary_hash, .r64b_board$summary$summary_hash)
    expect_equal(got$summary$figures, .r64b_board$summary$figures)
    expect_identical(got$reused, case$status == 200)
    expect_equal(got$head, .r64b_board$summary_head)
  }
})

test_that("a summary answer that is not a sealed summary stops", {
  client <- r64b_client()
  bad <- list(
    format = modifyList(.r64b_board$create_answer, list(summary = modifyList(.r64b_board$summary, list(format = "verdifax.period-summary.v2")))),
    hash = modifyList(.r64b_board$create_answer, list(summary = modifyList(.r64b_board$summary, list(summary_hash = "ABC")))),
    id = modifyList(.r64b_board$create_answer, list(id = 0)),
    reused = modifyList(.r64b_board$create_answer, list(reused = "no")),
    head = modifyList(.r64b_board$create_answer, list(head = modifyList(.r64b_board$summary_head, list(sequence = 31))))
  )
  for (name in names(bad)) {
    expect_error(
      httr2::with_mocked_responses(function(req) r64b_response(bad[[name]], 201),
                                   verdifax_create_summary(client, "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z")),
      "the server's", info = name
    )
  }
})

test_that("a summary period that is not two non-empty strings sends nothing", {
  client <- r64b_client()
  for (args in list(list("", "2026-11-02T00:00:00Z"), list("2026-11-01T00:00:00Z", NULL), list(1, 2),
                    list(c("a", "b"), "2026-11-02T00:00:00Z"), list(NA_character_, "x"))) {
    sent <- r64b_capture(
      expect_error(do.call(verdifax_create_summary, c(list(client), args)), "must be a time"),
      function(req) stop("sent")
    )
    expect_length(sent, 0)
  }
})

test_that("the summaries are listed, with a limit only when given", {
  client <- r64b_client()
  got <- NULL
  sent <- r64b_capture({
    got <- verdifax_list_summaries(client)
    verdifax_list_summaries(client, limit = 10)
  }, function(req) r64b_response(.r64b_board$list_answer))
  expect_equal(sent[[1]]$path, "/account/summaries")
  expect_null(sent[[1]]$query$limit)
  expect_equal(sent[[2]]$query$limit, "10")
  expect_equal(got$summaries[[1]]$summary_hash, .r64b_board$summary$summary_hash)
  for (limit in list(0, -1, 1.5, "10", NA)) {
    expect_error(verdifax_list_summaries(client, limit = limit), "limit must be a positive whole number")
  }
  expect_error(httr2::with_mocked_responses(function(req) r64b_response(list(limit = 50)),
                                            verdifax_list_summaries(client)), "no summaries list")
})

test_that("one summary is returned as the exact text the server sealed", {
  client <- r64b_client()
  text <- r64b_text(.r64b_board$summary)
  got <- NULL
  sent <- r64b_capture(got <- verdifax_get_summary(client, 1), function(req) r64b_response(text))
  expect_equal(sent[[1]]$path, "/account/summaries/1")
  expect_identical(got, text)
  wrong <- r64b_text(modifyList(.r64b_board$summary, list(format = "verdifax.period-summary.v0")))
  expect_error(httr2::with_mocked_responses(function(req) r64b_response(wrong), verdifax_get_summary(client, 1)),
               "not a sealed")
  expect_error(verdifax_get_summary(client, 0), "id must be a positive whole number")
})

test_that("a summary's head is returned as the exact text the server sent", {
  client <- r64b_client()
  text <- r64b_text(.r64b_board$summary_head)
  got <- NULL
  sent <- r64b_capture(got <- verdifax_get_summary_head(client, 4), function(req) r64b_response(text))
  expect_equal(sent[[1]]$path, "/account/summaries/4/head")
  expect_identical(got, text)
  expect_equal(jsonlite::fromJSON(got, simplifyVector = FALSE)$head_statement_hash, .r64b_board$summary$head_statement_hash)
  expect_error(httr2::with_mocked_responses(function(req) r64b_response(r64b_text(.r64b_board$summary)), verdifax_get_summary_head(client, 4)),
               "not a verdifax.feed-head.v1 statement")
  expect_error(verdifax_get_summary_head(client, 0), "id must be a positive whole number")
})

test_that("a create answer whose head is not the summary's stops", {
  client <- r64b_client()
  bad <- modifyList(.r64b_board$create_answer, list(head = modifyList(.r64b_board$summary_head, list(sequence = 31))))
  expect_error(httr2::with_mocked_responses(function(req) r64b_response(bad, 201),
                                            verdifax_create_summary(client, "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z")),
               "not the one its summary names")
})

test_that("the summary report is the PDF's bytes, and other bytes stop", {
  client <- r64b_client()
  pdf <- c(charToRaw("%PDF-1.7\n"), as.raw(0:20))
  got <- NULL
  sent <- r64b_capture(got <- verdifax_download_summary_report(client, 3),
                       function(req) r64b_response(pdf, type = "application/pdf"))
  expect_equal(sent[[1]]$path, "/account/summaries/3/report.pdf")
  expect_identical(got, pdf)
  expect_error(httr2::with_mocked_responses(function(req) r64b_response(charToRaw("<html>"), type = "text/html"),
                                            verdifax_download_summary_report(client, 3)), "not a PDF")
  expect_error(verdifax_download_summary_report(client, -3), "id must be a positive whole number")
})


# ── The response-time report ────────────────────────────────────────────────

test_that("the response-time report is asked for with its values and returned as sent", {
  client <- r64b_client()
  text <- r64b_text(.r64b_board$response_times)
  got <- NULL
  sent <- r64b_capture({
    got <- verdifax_get_response_times(client, "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z", target = 900, pack = TRUE)
    verdifax_get_response_times(client, "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z")
  }, function(req) r64b_response(text))
  expect_equal(sent[[1]]$path, "/account/signoffs/response-times")
  expect_equal(sent[[1]]$query, list(from = "2026-11-01T00:00:00Z", to = "2026-11-02T00:00:00Z", target = "900", pack = "1"))
  expect_equal(sent[[2]]$query, list(from = "2026-11-01T00:00:00Z", to = "2026-11-02T00:00:00Z"))
  expect_identical(got, text)
  report <- jsonlite::fromJSON(got, simplifyVector = FALSE)
  expect_equal(report$results[[1]]$standing, "within_target")
  expect_equal(report$aggregates$results, .r64b_board$response_times$aggregates$results)
  wrong <- r64b_text(modifyList(.r64b_board$response_times, list(form = "verdifax.response-times.v2")))
  expect_error(httr2::with_mocked_responses(function(req) r64b_response(wrong),
                                            verdifax_get_response_times(client, "a", "b")), "not a verdifax.response-times.v1")
})

test_that("a bad target, pack or period sends nothing", {
  client <- r64b_client()
  for (target in list(0, 31622401, 1.5, "900", NA)) {
    expect_error(verdifax_get_response_times(client, "a", "b", target = target), "target must be")
  }
  expect_silent(httr2::with_mocked_responses(function(req) r64b_response(.r64b_board$response_times),
                                             verdifax_get_response_times(client, "a", "b", target = 31622400)))
  expect_error(verdifax_get_response_times(client, "a", "b", pack = "yes"), "pack must be TRUE or FALSE")
  expect_error(verdifax_get_response_times(client, "", "b"), "from must be a time")
  expect_error(verdifax_get_response_times(client, "a", NULL), "to must be a time")
})


# ── The round 64 target records, as the server sends them ──────────────────

test_that("the target records read as the shared vector holds them", {
  passed <- .r64b_board$target_passed
  expect_equal(passed$format, "verdifax.signoff-target-passed.v1")
  expect_true("signoff.target_passed" %in% verdifax:::.SIGNAL_KINDS)
  expect_equal(.r64b_board$run_sealed$signoff_target, list(within = 600L, compare = "first_signoff", notice = "both"))
  expect_equal(.r64b_board$receipt_context$response_target$compare, "first_signoff")
})


# ── The rule in force: the shared vector ────────────────────────────────────

test_that("the rule in force is the shared vector's answer, from a list or from JSON text", {
  for (case in .r64b_rule$cases) {
    for (as_text in c(FALSE, TRUE)) {
      document <- if (as_text) r64b_text(case$document) else case$document
      history <- if (as_text && !is.null(case$policy_history)) r64b_text(case$policy_history) else case$policy_history
      if (isTRUE(case$expected_error)) {
        expect_error(verdifax_rule_in_force(document, history), info = case$name)
      } else {
        expect_identical(verdifax_rule_in_force(document, history), case$expected, info = case$name)
      }
    }
  }
})

test_that("every decision keeps its nine fields, absent history fields NULL", {
  got <- verdifax_rule_in_force(.r64b_rule$cases[[1]]$document)
  expect_identical(names(got[[1]]), c("policy", "activation_hash", "policy_hash", "fired_rule_id", "outcome", "found_by",
                                      "sequence", "chain_id", "activated_at"))
  expect_null(got[[1]]$sequence)
})

test_that("instants are compared to the nanosecond, offsets applied", {
  at <- verdifax:::.instant
  expect_identical(at("1970-01-01T00:00:00Z"), c(0, 0))
  expect_identical(at("2026-11-10T13:00:00.000000002Z"), c(as.numeric(as.POSIXct("2026-11-10 13:00:00", tz = "UTC")), 2))
  expect_identical(at("2026-11-10T15:00:00+01:00"), at("2026-11-10T14:00:00Z"))
  expect_true(verdifax:::.not_after(at("2026-11-10T13:00:00.000000001Z"), at("2026-11-10T13:00:00.000000002Z")))
  expect_false(verdifax:::.not_after(at("2026-11-10T13:00:00.000000002Z"), at("2026-11-10T13:00:00.000000001Z")))
  for (bad in list("yesterday", "2026-11-10 13:00:00Z", "2026-13-10T13:00:00Z", "2026-11-10T13:00:00.1234567890Z", 7)) {
    expect_null(at(bad))
  }
})

test_that("a policy history that is not a list of changes is refused", {
  expect_error(verdifax_rule_in_force(.r64b_rule$cases[[1]]$document, list(a = 1)), "policy_history must be a list")
  expect_error(verdifax_rule_in_force("not json"), "document is not JSON")
})

test_that("a refusal that names no change asks for the policy history by name", {
  case <- Filter(function(c) identical(c$name, "a refusal that names no change needs the policy history"), .r64b_rule$cases)[[1]]
  expect_error(verdifax_rule_in_force(case$document), "pass policy_history")
})

test_that("only policy changes in a history count, whatever else an item carries", {
  case <- Filter(function(c) identical(c$name, "with the history, the change in force at the refusal's clock"), .r64b_rule$cases)[[1]]
  other <- modifyList(case$policy_history[[1]], list(format = "verdifax.chain-interrupted.v1", sequence = 9L,
                                                     activated_at = "2026-11-10T12:10:00Z", activation_hash = strrep("f", 64)))
  history <- list(case$policy_history[[1]], other)
  expect_identical(verdifax_rule_in_force(case$document, history), case$expected)
})
