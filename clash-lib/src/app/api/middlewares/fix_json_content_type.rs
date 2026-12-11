use axum::{
    extract::Request, http::HeaderValue, middleware::Next, response::Response,
};

pub(crate) async fn fix_content_type(mut req: Request, next: Next) -> Response {
    // metacubexd sends JSON string bodies without a Content-Type, so fetch()
    // labels them text/plain.
    if let Some(content_type) = req.headers().get("content-type")
        && content_type
            .to_str()
            .is_ok_and(|v| v.to_ascii_lowercase().starts_with("text/plain"))
    {
        // Modify headers to set correct content-type
        req.headers_mut()
            .insert("content-type", HeaderValue::from_static("application/json"));
    }

    next.run(req).await
}
