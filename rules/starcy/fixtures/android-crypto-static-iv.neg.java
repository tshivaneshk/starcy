class A { void f() { byte[] b = new byte[12]; new SecureRandom().nextBytes(b); GCMParameterSpec s = new GCMParameterSpec(128, b); } }
