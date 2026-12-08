# Case list group e_sdk, part shadowpar: SDK transport parity rows, R side.
# Each test is named after its case ID. Most requests are answered by an
# httr2 mock; the timing and User-Agent cases use a small HTTP server on
# 127.0.0.1 (python3, started with processx). Nothing leaves this machine.

esdk_sp_response <- function(text = "{\"status\":\"ok\"}", status = 200, type = "application/json") {
  httr2::response(status_code = status, headers = paste0("Content-Type: ", type), body = charToRaw(text))
}

# Runs `code` with every request answered by `reply(i, req)`; returns the
# requests seen.
esdk_sp_capture <- function(code, reply = function(i, req) esdk_sp_response()) {
  seen <- list()
  mock <- function(req) {
    seen[[length(seen) + 1]] <<- req
    reply(length(seen), req)
  }
  httr2::with_mocked_responses(mock, code)
  seen
}

esdk_sp_path <- function(req) httr2::url_parse(httr2::req_get_url(req))$path
esdk_sp_header <- function(req, name) {
  headers <- httr2::req_get_headers(req, redacted = "reveal")
  headers[[name]]
}

esdk_sp_without_env <- function(code) {
  withr::local_envvar(c(
    VERDIFAX_BASE_URL = NA, VERDIFAX_API_URL = NA, VERDIFAX_API_KEY = NA,
    VERDIFAX_TIMEOUT_MS = NA, VERDIFAX_MAX_RETRIES = NA, VERDIFAX_USER_AGENT = NA
  ))
  force(code)
}

# A small HTTP server on 127.0.0.1, run in a background R process (callr)
# with base R sockets, one connection at a time. Request n is answered with
# statuses[n] (the last one repeats) after `delay` seconds; a 200 carries
# `ok_body` with `ok_type`, any other status {"error":"busy"}. Each request's
# User-Agent line is logged. Returns list(url, log, stop).
esdk_sp_server <- function(delay = 0, statuses = 200, ok_body = "{\"status\":\"ok\"}",
                           ok_type = "application/json") {
  if (!requireNamespace("callr", quietly = TRUE)) {
    skip("callr not available for the local server")
  }
  dir <- tempfile("esdk-sp-")
  dir.create(dir)
  log <- file.path(dir, "log.txt")
  port_file <- file.path(dir, "port")
  serve <- function(delay, statuses, ok_body, ok_type, log, port_file) {
    port <- NULL
    for (try_port in sample(20000:40000, 50)) {
      srv <- tryCatch(serverSocket(try_port), error = function(e) NULL)
      if (!is.null(srv)) {
        port <- try_port
        break
      }
    }
    writeLines(as.character(port), paste0(port_file, ".tmp"))
    file.rename(paste0(port_file, ".tmp"), port_file)
    n <- 0
    repeat {
      con <- socketAccept(srv, blocking = TRUE, open = "r+b", timeout = 3600)
      n <- n + 1
      lines <- character()
      repeat {
        line <- readLines(con, n = 1, warn = FALSE)
        if (length(line) == 0 || line == "" || line == "\r") break
        lines <- c(lines, sub("\r$", "", line))
      }
      ua <- grep("^user-agent:", lines, ignore.case = TRUE, value = TRUE)
      cat(if (length(ua)) ua[1] else "<no user-agent>", "\n", file = log, append = TRUE, sep = "")
      Sys.sleep(delay)
      status <- statuses[min(n, length(statuses))]
      body <- if (status == 200) ok_body else "{\"error\":\"busy\"}"
      type <- if (status == 200) ok_type else "application/json"
      head <- paste0(
        "HTTP/1.1 ", status, if (status == 200) " OK" else " Busy", "\r\n",
        "Content-Type: ", type, "\r\nContent-Length: ", nchar(body, "bytes"),
        "\r\nConnection: close\r\n\r\n"
      )
      try(writeBin(charToRaw(paste0(head, body)), con), silent = TRUE)
      try(close(con), silent = TRUE)
    }
  }
  proc <- callr::r_bg(serve, args = list(delay, statuses, ok_body, ok_type, log, port_file))
  for (i in 1:200) {
    if (file.exists(port_file) || !proc$is_alive()) break
    Sys.sleep(0.05)
  }
  if (!file.exists(port_file)) {
    proc$kill()
    unlink(dir, recursive = TRUE)
    stop("local server did not start")
  }
  port <- readLines(port_file, warn = FALSE)
  list(
    url = paste0("http://127.0.0.1:", port),
    log = function() if (file.exists(log)) readLines(log, warn = FALSE) else character(),
    stop = function() {
      proc$kill()
      unlink(dir, recursive = TRUE)
    }
  )
}

test_that("E-par-01: every trailing slash of the base URL is removed", {
  for (tail in c("/", "//", "////")) {
    client <- verdifax_client(base_url = paste0("http://mock.invalid", tail))
    expect_equal(client$base_url, "http://mock.invalid")
    seen <- esdk_sp_capture(verdifax_health(client))
    expect_equal(esdk_sp_path(seen[[1]]), "/health")
  }
})

test_that("E-par-02: a base URL's path prefix is kept (SUSPECT; test-case-list.R 'case E-par-02')", {
  client <- verdifax_client(base_url = "http://mock.invalid/verdifax/", api_key = "k")
  seen <- esdk_sp_capture({
    verdifax_health(client)
    verdifax_get_run(client, 7)
  })
  expect_equal(vapply(seen, esdk_sp_path, ""), c("/verdifax/health", "/verdifax/runs/7"))
})

test_that("E-par-03: an empty base URL with no environment means production", {
  # The environment half is in test-caselist-e_sdk-fixed.R.
  esdk_sp_without_env({
    expect_equal(verdifax_client(base_url = "")$base_url, "https://api.verdifax.com")
  })
})

test_that("E-par-04: the constructor with no key uses VERDIFAX_API_KEY", {
  esdk_sp_without_env({
    withr::local_envvar(VERDIFAX_API_KEY = "env-key")
    seen <- esdk_sp_capture(verdifax_health(verdifax_client(base_url = "http://mock.invalid")))
    expect_equal(esdk_sp_header(seen[[1]], "X-Verdifax-Key"), "env-key")
  })
})

test_that("E-par-05: an explicit api_key of \"\" sends no key even with VERDIFAX_API_KEY set", {
  esdk_sp_without_env({
    withr::local_envvar(VERDIFAX_API_KEY = "env-key")
    seen <- esdk_sp_capture(verdifax_health(verdifax_client(base_url = "http://mock.invalid", api_key = "")))
    expect_null(esdk_sp_header(seen[[1]], "X-Verdifax-Key"))
  })
})

test_that("E-par-07: max_retries 0 turns retries off", {
  srv <- esdk_sp_server(statuses = 503)
  on.exit(srv$stop(), add = TRUE)
  client <- verdifax_client(base_url = srv$url, max_retries = 0, retry_base_delay = 0)
  expect_error(verdifax_health(client), class = "httr2_http_503")
  expect_length(srv$log(), 1)
})

test_that("E-par-08: retry_base_delay 0 means no wait between retries", {
  srv <- esdk_sp_server(statuses = 503)
  on.exit(srv$stop(), add = TRUE)
  client <- verdifax_client(base_url = srv$url, max_retries = 3, retry_base_delay = 0)
  start <- Sys.time()
  expect_error(verdifax_health(client), class = "httr2_http_503")
  expect_length(srv$log(), 4)
  expect_lt(as.numeric(difftime(Sys.time(), start, units = "secs")), 1)
})

test_that("E-par-09: a negative retry_base_delay is refused when the client is built (SUSPECT; test-case-list.R 'case E-par-09')", {
  for (bad in list(-1, -0.001, NaN)) {
    expect_error(verdifax_client(base_url = "http://mock.invalid", retry_base_delay = bad), "retry_base_delay")
  }
  expect_no_error(verdifax_client(base_url = "http://mock.invalid", retry_base_delay = 0))
})

test_that("E-par-10: max_retries 1.5 is refused before any request", {
  client <- verdifax_client(base_url = "http://mock.invalid", max_retries = 1.5)
  seen <- esdk_sp_capture(expect_error(verdifax_health(client), "whole number"))
  expect_length(seen, 0)
})

test_that("E-par-12: each try of a GET gets its own timeout", {
  srv <- esdk_sp_server(delay = 0.6)
  on.exit(srv$stop(), add = TRUE)
  client <- verdifax_client(base_url = srv$url, timeout = 0.2, max_retries = 2, retry_base_delay = 0)
  expect_error(verdifax_health(client))
  # The server answers one connection at a time, so the later tries are
  # logged as it reaches them.
  for (i in 1:60) {
    if (length(srv$log()) >= 3) break
    Sys.sleep(0.1)
  }
  expect_length(srv$log(), 3)
})

test_that("E-par-13: VERDIFAX_TIMEOUT_MS and VERDIFAX_MAX_RETRIES with trailing text or a decimal are refused", {
  esdk_sp_without_env({
    for (case in list(c("VERDIFAX_TIMEOUT_MS", "5000ms"), c("VERDIFAX_TIMEOUT_MS", "1.5"),
                      c("VERDIFAX_MAX_RETRIES", "1.5"), c("VERDIFAX_MAX_RETRIES", "3x"))) {
      withr::with_envvar(stats::setNames(case[2], case[1]), {
        expect_error(verdifax_from_env(), "is not an integer")
      })
    }
  })
})

test_that("E-par-15: a stage refusal names its stage on the error", {
  client <- verdifax_client(base_url = "http://mock.invalid", api_key = "k")
  err <- NULL
  esdk_sp_capture(
    err <- tryCatch(
      verdifax_attest(client, "x", strrep("a", 64), "r", strrep("b", 64)),
      error = function(e) e
    ),
    function(i, req) esdk_sp_response("{\"error\":\"denied\",\"error_stage\":\"PEPG\"}", 422)
  )
  expect_s3_class(err, "httr2_http_422")
  expect_equal(err$error_stage, "PEPG")
})

test_that("E-par-16: 401 and 404 have their own error classes", {
  client <- verdifax_client(base_url = "http://mock.invalid", api_key = "k")
  for (status in c(401, 404)) {
    esdk_sp_capture(
      expect_error(verdifax_get_run(client, 7), class = paste0("httr2_http_", status)),
      function(i, req) esdk_sp_response("{\"error\":\"e\"}", status)
    )
  }
})

test_that("E-par-18: an error body's error_code and extra fields are readable from the error", {
  client <- verdifax_client(base_url = "http://mock.invalid", api_key = "k")
  err <- NULL
  esdk_sp_capture(
    err <- tryCatch(
      verdifax_attest(client, "x", strrep("a", 64), "r", strrep("b", 64)),
      error = function(e) e
    ),
    function(i, req) esdk_sp_response(
      "{\"error\":\"trial_quota_exceeded\",\"error_code\":\"TRIAL_QUOTA\",\"limit\":5000,\"used\":5000}", 429
    )
  )
  body <- httr2::resp_body_json(err$resp)
  expect_equal(body$error_code, "TRIAL_QUOTA")
  expect_equal(body$limit, 5000)
})

test_that("E-par-20: the audit PDF goes through the retried GET", {
  srv <- esdk_sp_server(statuses = c(503, 200), ok_body = "%PDF-1.7 test", ok_type = "application/pdf")
  on.exit(srv$stop(), add = TRUE)
  client <- verdifax_client(base_url = srv$url, api_key = "k", retry_base_delay = 0)
  pdf <- verdifax_download_audit_pdf(client, 7)
  expect_length(srv$log(), 2)
  expect_equal(rawToChar(pdf), "%PDF-1.7 test")
})

test_that("E-par-21: a run id that is not a whole number above zero is refused before sending", {
  client <- verdifax_client(base_url = "http://mock.invalid", api_key = "k")
  seen <- esdk_sp_capture({
    for (bad in list(1.5, NaN, "7", "../account", Inf, 0, -1)) {
      expect_error(verdifax_get_run(client, bad), "run_id must be a positive whole number")
    }
  })
  expect_length(seen, 0)
})

test_that("E-par-23: a very large numeric id is written in full", {
  client <- verdifax_client(base_url = "http://mock.invalid", api_key = "k")
  seen <- esdk_sp_capture(
    try(verdifax_get_run(client, 2^60), silent = TRUE),
    function(i, req) esdk_sp_response("{\"error\":\"no\"}", 404)
  )
  expect_equal(esdk_sp_path(seen[[1]]), "/runs/1152921504606846976")
})
