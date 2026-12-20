class A extends Activity { void f() { Intent nested = getIntent().getParcelableExtra("next"); startActivity(nested); } }
