class A { Cursor f(SQLiteDatabase db, String name) { return db.rawQuery("SELECT * FROM users WHERE name = ?", new String[]{ name }); } }
