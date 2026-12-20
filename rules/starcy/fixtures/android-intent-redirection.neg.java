class A extends Activity { void f() { Intent nested = getIntent().getParcelableExtra("next"); if (nested != null && getPackageName().equals(nested.getPackage())) { startActivity(nested); } } }
