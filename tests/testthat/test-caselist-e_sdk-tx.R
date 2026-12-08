# Case list group e_sdk, SDK transport rows (December 8, 2026).
# Each test is named after its case ID and checks the "Right answer" column of
# the Verdifax case list E-sdks-connector-cli.md against the working
# tree. Requests are answered by httr2's mock, or, where retries or the wire
# matter (httr2's mock skips retries), by a small base-R server on 127.0.0.1
# run in its own process through processx and stopped after each test. Rows whose right
# answer the code does not give today are in test-caselist-e_sdk-tx-open.R,
# skipped.

.esdk_tx_hash <- strrep("a", 64)
.esdk_tx_hash2 <- strrep("b", 64)
.esdk_tx_env_names <- c(
  "VERDIFAX_BASE_URL", "VERDIFAX_API_URL", "VERDIFAX_API_KEY", "VERDIFAX_TIMEOUT_MS",
  "VERDIFAX_USER_AGENT", "VERDIFAX_MAX_RETRIES", "VERDIFAX_SIGNING_KEY"
)

# Clears every Verdifax variable for the calling test, then sets `values`.
esdk_tx_env <- function(values = list(), envir = parent.frame()) {
  cleared <- stats::setNames(as.list(rep(NA, length(.esdk_tx_env_names))), .esdk_tx_env_names)
  withr::local_envvar(utils::modifyList(cleared, values), .local_envir = envir)
}

esdk_tx_response <- function(text, status = 200, type = "application/json", headers = list()) {
  header_lines <- c(paste0("Content-Type: ", type),
                    unlist(Map(function(n, v) paste0(n, ": ", v), names(headers), headers)))
  httr2::response(status_code = status, headers = header_lines, body = charToRaw(text))
}

# Runs `code` with every request answered by `reply`; returns the result and
# the requests seen.
esdk_tx_mock <- function(reply, code) {
  seen <- list()
  mock <- function(req) {
    seen[[length(seen) + 1]] <<- req
    reply
  }
  result <- tryCatch(httr2::with_mocked_responses(mock, code), error = function(e) e)
  list(result = result, seen = seen)
}

# A one-request-at-a-time HTTP server in base R, run in its own Rscript
# process: R alone, so the tests need no other program.
.esdk_tx_server_r <- '
args <- commandArgs(TRUE)
script <- jsonlite::fromJSON(args[1], simplifyVector = FALSE)
srv <- NULL
for (try in 1:50) {
  port <- sample(20000:60000, 1)
  srv <- tryCatch(serverSocket(port), error = function(e) NULL)
  if (!is.null(srv)) break
}
writeLines(as.character(port), args[2])
n <- 0
repeat {
  con <- socketAccept(srv, blocking = TRUE, open = "r+b", timeout = 600)
  request <- sub("\r$", "", readLines(con, n = 1))
  len <- 0
  repeat {
    line <- sub("\r$", "", readLines(con, n = 1))
    if (length(line) == 0 || line == "") break
    if (grepl("^content-length:", tolower(line))) len <- as.integer(sub("^[^:]*:[[:space:]]*", "", line))
  }
  if (len > 0) readBin(con, "raw", n = len)
  n <- n + 1
  parts <- strsplit(request, " ")[[1]]
  cat(jsonlite::toJSON(list(t = as.numeric(Sys.time()), method = parts[1], path = parts[2]), auto_unbox = TRUE),
      "\n", file = args[3], append = TRUE, sep = "")
  step <- script[[min(n, length(script))]]
  if (isTRUE(step$drop)) {
    close(con)
    next
  }
  if (!is.null(step$delay)) Sys.sleep(step$delay)
  body <- charToRaw(enc2utf8(step$body %||% ""))
  status <- step$status %||% 200
  head <- c(paste0("HTTP/1.1 ", status, " X"), "Connection: close", paste0("Content-Length: ", length(body)))
  for (name in names(step$headers)) head <- c(head, paste0(name, ": ", step$headers[[name]]))
  tryCatch({
    writeBin(charToRaw(paste0(paste(head, collapse = "\r\n"), "\r\n\r\n")), con)
    writeBin(body, con)
    flush(con)
  }, error = function(e) NULL)
  close(con)
}
'

# Starts a server answering request n with script[[min(n, length)]], each a
# list of status, body, headers, delay (seconds) or drop = TRUE (close the
# connection with no answer). Returns the base URL and a function giving the
# requests seen. Stopped when the calling test ends.
esdk_tx_server <- function(script, envir = parent.frame()) {
  dir <- withr::local_tempdir(.local_envir = envir)
  writeLines(.esdk_tx_server_r, file.path(dir, "server.R"))
  writeLines(jsonlite::toJSON(script, auto_unbox = TRUE), file.path(dir, "script.json"))
  port_file <- file.path(dir, "port")
  log_file <- file.path(dir, "log")
  file.create(log_file)
  rscript <- file.path(R.home("bin"), "Rscript")
  proc <- processx::process$new(rscript, c(file.path(dir, "server.R"), file.path(dir, "script.json"),
                                           port_file, log_file), stdout = NULL, stderr = NULL)
  withr::defer(proc$kill(), envir = envir)
  for (i in 1:200) {
    if (file.exists(port_file) && length(readLines(port_file, warn = FALSE)) > 0) break
    Sys.sleep(0.05)
  }
  port <- readLines(port_file, warn = FALSE)[1]
  list(
    base = paste0("http://127.0.0.1:", port),
    seen = function() {
      lines <- readLines(log_file, warn = FALSE)
      lapply(lines, jsonlite::fromJSON)
    }
  )
}

esdk_tx_client <- function(base_url = "http://mock.invalid", ...) {
  verdifax_client(base_url = base_url, api_key = "k", retry_base_delay = 0.001, ...)
}

# ── Client construction and settings ────────────────────────────────────────

test_that("E-tx-08: an empty VERDIFAX_BASE_URL is treated as unset", {
  esdk_tx_env(list(VERDIFAX_BASE_URL = ""))
  expect_equal(verdifax_client()$base_url, "https://api.verdifax.com")
  expect_equal(verdifax_from_env()$base_url, "https://api.verdifax.com")
  withr::local_envvar(VERDIFAX_API_URL = "http://fallback.invalid")
  expect_equal(verdifax_client()$base_url, "http://fallback.invalid")
  expect_equal(verdifax_from_env()$base_url, "http://fallback.invalid")
})

test_that("E-tx-12: an empty VERDIFAX_API_KEY sends no key", {
  esdk_tx_env(list(VERDIFAX_API_KEY = ""))
  client <- verdifax_client(base_url = "http://mock.invalid")
  expect_null(client$api_key)
  expect_null(verdifax_from_env()$api_key)
  out <- esdk_tx_mock(esdk_tx_response('{"ok":true}'), verdifax_health(client))
  expect_true(out$result$ok)
  expect_null(out$seen[[1]]$headers[["X-Verdifax-Key"]])
})

# ── Environment builders ────────────────────────────────────────────────────

test_that("E-tenv-03: a VERDIFAX_MAX_RETRIES that is a word is refused, naming the variable", {
  esdk_tx_env(list(VERDIFAX_MAX_RETRIES = "three"))
  expect_error(verdifax_from_env(), "VERDIFAX_MAX_RETRIES")
})

test_that("E-tenv-05: VERDIFAX_MAX_RETRIES=-1 turns retries off", {
  server <- esdk_tx_server(list(list(status = 503, body = '{"error":"down"}')))
  esdk_tx_env(list(VERDIFAX_MAX_RETRIES = "-1", VERDIFAX_BASE_URL = server$base))
  client <- verdifax_from_env()
  expect_error(verdifax_health(client), class = "httr2_http_503")
  expect_length(server$seen(), 1)
})

test_that("E-tenv-06: VERDIFAX_TIMEOUT_MS unset or empty gives 90 seconds", {
  esdk_tx_env()
  expect_equal(verdifax_from_env()$timeout, 90)
  withr::local_envvar(VERDIFAX_TIMEOUT_MS = "")
  expect_equal(verdifax_from_env()$timeout, 90)
})

test_that("E-tenv-07: the from-environment builder never reads a signing key", {
  esdk_tx_env(list(VERDIFAX_SIGNING_KEY = strrep("00", 32)))
  expect_null(verdifax_from_env()$signer)
  expect_null(verdifax_client()$signer)
})

# ── Retries and backoff ─────────────────────────────────────────────────────

test_that("E-rt-03: a GET after a network failure is retried and the answer returned", {
  server <- esdk_tx_server(list(list(drop = TRUE), list(status = 200, body = '{"ok":true}')))
  out <- verdifax_health(esdk_tx_client(server$base))
  expect_true(out$ok)
  expect_length(server$seen(), 2)
})

test_that("E-rt-04: a GET answered 503 until the budget is spent stops with the API error", {
  server <- esdk_tx_server(list(list(status = 503, body = '{"error":"down for maintenance"}')))
  err <- tryCatch(verdifax_health(esdk_tx_client(server$base, max_retries = 2)), error = function(e) e)
  expect_s3_class(err, "httr2_http_503")
  expect_match(conditionMessage(err), "down for maintenance")
  expect_length(server$seen(), 3)
})

test_that("E-rt-05: a GET that fails on the network every time stops after budget + 1 tries", {
  server <- esdk_tx_server(list(list(drop = TRUE)))
  expect_error(verdifax_health(esdk_tx_client(server$base, max_retries = 2)), class = "httr2_failure")
  expect_length(server$seen(), 3)
})

test_that("E-rt-07: a GET answered 500 is not retried", {
  server <- esdk_tx_server(list(list(status = 500, body = '{"error":"boom"}')))
  expect_error(verdifax_health(esdk_tx_client(server$base)), class = "httr2_http_500")
  expect_length(server$seen(), 1)
})

test_that("E-rt-12: a negative max_retries sends one request", {
  server <- esdk_tx_server(list(list(status = 503, body = '{"error":"down"}')))
  expect_error(verdifax_health(esdk_tx_client(server$base, max_retries = -1)), class = "httr2_http_503")
  expect_length(server$seen(), 1)
})

test_that("E-rt-14: a Retry-After over 60 seconds stops with the 429 at once", {
  # Regression test: test-case-list.R "case E-rt-14: ...".
  server <- esdk_tx_server(list(list(status = 429, body = '{"error":"rate limit exceeded"}',
                                     headers = list(`Retry-After` = "86400"))))
  started <- Sys.time()
  expect_error(verdifax_health(esdk_tx_client(server$base)), class = "httr2_http_429")
  expect_length(server$seen(), 1)
  expect_lt(as.numeric(difftime(Sys.time(), started, units = "secs")), 5)
})

# ── Timeouts ────────────────────────────────────────────────────────────────

test_that("E-to-02: a GET slower than the timeout is a connection error, not an API error", {
  server <- esdk_tx_server(list(list(status = 200, body = '{"ok":true}', delay = 3)))
  started <- Sys.time()
  err <- tryCatch(verdifax_health(esdk_tx_client(server$base, timeout = 0.3, max_retries = 0)),
                  error = function(e) e)
  expect_s3_class(err, "httr2_failure")
  expect_false(inherits(err, "httr2_http"))
  expect_lt(as.numeric(difftime(Sys.time(), started, units = "secs")), 2.5)
})

# ── HTTP status to error mapping ────────────────────────────────────────────

test_that("E-err-10: the trial quota 429 on POST /execute is not retried and keeps the body", {
  body <- '{"error":"trial_quota_exceeded","message":"This trial key has used its runs.","limit":100,"used":100,"window_days":30}'
  server <- esdk_tx_server(list(list(status = 429, body = body, headers = list(`Retry-After` = "86400"))))
  err <- tryCatch(
    verdifax_execute(esdk_tx_client(server$base), "p", .esdk_tx_hash, "r", .esdk_tx_hash2),
    error = function(e) e
  )
  expect_s3_class(err, "httr2_http_429")
  expect_match(conditionMessage(err), "trial_quota_exceeded")
  kept <- jsonlite::fromJSON(httr2::resp_body_string(err$resp))
  expect_equal(kept$message, "This trial key has used its runs.")
  expect_equal(kept$limit, 100)
  expect_length(server$seen(), 1)
})

test_that("E-err-12: an HTML error body is httr2's error with no server detail", {
  html <- "<html><body>Bad gateway from the proxy</body></html>"
  out <- esdk_tx_mock(esdk_tx_response(html, status = 500, type = "text/html"),
                      verdifax_health(esdk_tx_client()))
  expect_s3_class(out$result, "httr2_http_500")
  expect_false(grepl("Bad gateway from the proxy", conditionMessage(out$result), fixed = TRUE))
})

test_that("E-err-13: an empty error body is httr2's default error", {
  out <- esdk_tx_mock(httr2::response(status_code = 500), verdifax_health(esdk_tx_client()))
  expect_s3_class(out$result, "httr2_http_500")
  expect_match(conditionMessage(out$result), "500")
})

# ── Response parsing ────────────────────────────────────────────────────────

test_that("E-rsp-02: a 2xx answer that is not JSON stops with the SDK's own error", {
  # Regression test: test-case-list.R "case E-rsp-02: ...".
  out <- esdk_tx_mock(esdk_tx_response("<html>sign in</html>", type = "text/html"),
                      verdifax_health(esdk_tx_client()))
  expect_s3_class(out$result, "verdifax_response_error")
})

test_that("E-rsp-04: a field the SDK does not know is kept", {
  out <- esdk_tx_mock(esdk_tx_response('{"ok":true,"brand_new_field":{"x":1}}'),
                      verdifax_health(esdk_tx_client()))
  expect_equal(out$result$brand_new_field$x, 1)
})

test_that("E-rsp-05: an answer with an empty list is an empty list", {
  out <- esdk_tx_mock(esdk_tx_response('{"ok":true,"webhooks":[]}'),
                      verdifax_list_webhooks(esdk_tx_client()))
  expect_false(inherits(out$result, "error"))
  expect_length(out$result$webhooks, 0)
  hist <- esdk_tx_mock(esdk_tx_response("[]"), verdifax_get_policy_history(esdk_tx_client()))
  expect_length(jsonlite::fromJSON(hist$result, simplifyVector = FALSE), 0)
})

# ── User agent ──────────────────────────────────────────────────────────────

test_that("E-ua-03: VERDIFAX_USER_AGENT set is used and empty gives the default", {
  esdk_tx_env(list(VERDIFAX_USER_AGENT = "custom/1", VERDIFAX_BASE_URL = "http://mock.invalid"))
  set <- esdk_tx_mock(esdk_tx_response('{"ok":true}'), verdifax_health(verdifax_from_env()))
  expect_equal(set$seen[[1]]$headers[["User-Agent"]], "custom/1")
  withr::local_envvar(VERDIFAX_USER_AGENT = "")
  empty <- esdk_tx_mock(esdk_tx_response('{"ok":true}'), verdifax_health(verdifax_from_env()))
  expect_equal(empty$seen[[1]]$headers[["User-Agent"]],
               paste0("verdifax-r/", utils::packageVersion("verdifax")))
})

# ── Client-side validation helpers ──────────────────────────────────────────

test_that("E-val-04 E-val-05 E-val-06 E-val-08: verdifax_validate_hex64 refuses bad values", {
  bad <- list(
    `E-val-04` = strrep("a", 65),
    `E-val-05` = paste0("g", strrep("a", 63)),
    `E-val-05` = paste0("Z", strrep("a", 63)),
    `E-val-06` = "",
    `E-val-08` = paste0(strrep("a", 63), "é"),
    `E-val-08` = paste0(strrep("a", 63), "\n"),
    `E-val-08` = paste0(strrep("a", 64), "\n")
  )
  for (value in bad) {
    expect_error(verdifax_validate_hex64(value, "program_id"), "program_id")
  }
})

test_that("E-val-07: verdifax_validate_hex64 refuses a value that is not one string", {
  for (value in list(7, NULL, NA, NA_character_, c(.esdk_tx_hash, .esdk_tx_hash2), list(.esdk_tx_hash))) {
    expect_error(verdifax_validate_hex64(value, "program_id"), "program_id")
  }
})

test_that("E-val-09 E-val-10: verdifax_validate_route_id accepts printable ASCII and 256 characters", {
  for (value in c("a.b", "a/b", " ~", "x:y", strrep("r", 256))) {
    expect_invisible(verdifax_validate_route_id(value))
    expect_true(verdifax_validate_route_id(value))
  }
})

test_that("E-val-14: verdifax_validate_route_id refuses control characters", {
  for (value in c("a\nb", "a\tb", "a\x7fb", "a\x01b")) {
    expect_error(verdifax_validate_route_id(value), "route_id")
  }
})

test_that("E-val-15: verdifax_validate_route_id refuses a value that is not a string", {
  for (value in list(NULL, 5, NA, TRUE)) {
    expect_error(verdifax_validate_route_id(value), "route_id")
  }
})

# ── Path parameter encoding ─────────────────────────────────────────────────

test_that("E-path-02: a share token with non-ASCII letters is UTF-8 percent-encoded", {
  out <- esdk_tx_mock(esdk_tx_response("{}"),
                      verdifax_get_public_bundle_by_token(verdifax_client(base_url = "http://mock.invalid"), "é"))
  expect_equal(out$seen[[1]]$url, "http://mock.invalid/public/runs/%C3%A9/bundle.json")
})

test_that("E-path-05: customer ids (route, job, step) never change the route", {
  out <- esdk_tx_mock(
    esdk_tx_response('{"ok":true,"manifest":{}}'),
    verdifax_execute(esdk_tx_client(), "p", .esdk_tx_hash, "../x/y:z", .esdk_tx_hash2,
                     job = list(job_id = "..", step_id = "a:b.c"))
  )
  req <- out$seen[[1]]
  expect_equal(req$url, "http://mock.invalid/execute")
  expect_equal(req$body$data$route_id, "../x/y:z")
  expect_equal(req$body$data$job$job_id, "..")
})
