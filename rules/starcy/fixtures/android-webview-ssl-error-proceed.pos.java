class A extends WebViewClient { public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError e) { handler.proceed(); } }
