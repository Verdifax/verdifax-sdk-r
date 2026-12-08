# The answer a mock gives a request when a test names none: for
# POST /execute/batch, one result per row, in order, as the server answers
# (the client checks this); for any other request, `otherwise`.
batch_aware_answer <- function(req, otherwise) {
  path <- httr2::url_parse(httr2::req_get_url(req))$path
  if (identical(httr2::req_get_method(req), "POST") && identical(path, "/execute/batch")) {
    rows <- length(httr2::req_get_body(req)$runs)
    results <- paste0("{\"index\":", seq_len(rows) - 1, ",\"ok\":true,\"run_id\":", seq_len(rows), "}",
                      collapse = ",")
    return(httr2::response(
      status_code = 200,
      headers = "Content-Type: application/json",
      body = charToRaw(paste0("{\"ok\":true,\"results\":[", results, "]}"))
    ))
  }
  otherwise
}
