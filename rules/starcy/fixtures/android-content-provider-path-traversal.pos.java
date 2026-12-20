class A { ParcelFileDescriptor f(File baseDir, Uri uri) throws Exception { return ParcelFileDescriptor.open(new File(baseDir, uri.getLastPathSegment()), ParcelFileDescriptor.MODE_READ_ONLY); } }
