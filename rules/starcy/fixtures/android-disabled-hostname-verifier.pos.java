class A { void f(HttpsURLConnection conn) { conn.setHostnameVerifier((hostname, session) -> true); } }
