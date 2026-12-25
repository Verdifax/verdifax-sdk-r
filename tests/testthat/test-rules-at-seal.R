# SDK 1.23.0: a run.sealed feed entry that carries rules_at_seal is read as
# the server sent it. The records are the server's own, from
# run-sealed-rules-at-seal-vector.json (the server's file, copied unchanged).
# The request is answered by a mock, so nothing reaches the network.

.ras_vector <- jsonlite::fromJSON(testthat::test_path("run-sealed-rules-at-seal-vector.json"), simplifyVector = FALSE)
.ras_records <- lapply(.ras_vector$records, function(case) case$record)
.ras_with_rules <- Filter(function(record) !is.null(record$rules_at_seal), .ras_records)

test_that("the vector holds one record with program_record and one without", {
  expect_identical(vapply(.ras_with_rules, function(record) !is.null(record$rules_at_seal$program_record), logical(1)),
                   c(FALSE, TRUE))
})

test_that("a run.sealed entry with rules_at_seal is read as the server sent it", {
  events <- lapply(.ras_records, function(record) {
    sequence <- record$signal$signal_sequence
    list(id = paste0("account-7/", sequence), type = "com.verdifax.run.sealed",
         data = list(kind = "run.sealed", sequence = sequence, entry = record))
  })
  page <- jsonlite::toJSON(list(events = events, next_after = 16, newest = 16), auto_unbox = TRUE)
  got <- httr2::with_mocked_responses(
    function(req) httr2::response(200, headers = list(`Content-Type` = "application/json"), body = charToRaw(page)),
    verdifax_get_signals(verdifax_client(base_url = "http://mock.invalid", api_key = "vfx_test"))
  )
  entries <- lapply(got$events, function(event) event$data$entry)
  expect_identical(entries, .ras_records)
  expect_null(entries[[1]]$rules_at_seal)
  expect_identical(entries[[2]]$rules_at_seal$program_check, list(value = "required", source = "default"))
  expect_null(entries[[2]]$rules_at_seal$program_record)
  expect_identical(entries[[3]]$rules_at_seal$program_record, "revoked")
})
