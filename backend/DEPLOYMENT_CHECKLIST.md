# Checklist deployment backend

Status: persiapan pengujian; belum siap digunakan untuk produksi.

- Pilih dan tinjau artefak source yang tepat: worktree berisi perubahan lokal yang belum tentu ada dalam commit Git.
- Gunakan MongoDB yang mendukung replica set dan transaksi. Pastikan akses jaringan dan hak akun database sesuai kebutuhan. Jangan gunakan database produksi untuk pengujian.
- Siapkan `MONGO_URL`, `DB_NAME`, `JWT_SECRET` (minimal 32 karakter acak), dan `CORS_ORIGINS` secara rahasia melalui pengaturan layanan. Jangan commit `.env` atau tulis nilai secret dalam dokumentasi.
- Konfigurasikan integrasi opsional hanya jika dibutuhkan; uji penyimpanan foto dan layanan lain secara terpisah. Jangan bergantung pada filesystem sementara untuk data yang harus bertahan.
- `GET /api/` menunjukkan proses merespons; `GET /api/health/ready` memeriksa ping MongoDB dengan batas waktu. Ping tidak membuktikan transaksi atau seluruh integrasi berfungsi.
- Bootstrap Owner melalui email telah diimplementasikan secara lokal tetapi belum diverifikasi end-to-end dengan layanan email nyata. Hanya gunakan database kosong khusus pengujian hingga verifikasi selesai. Nonaktifkan `BOOTSTRAP_OWNER` dan hapus kredensial bootstrap setelah startup berhasil, sebelum restart. Lihat `BOOTSTRAP_EMAIL.md`.
- Token persetujuan sekali pakai disimpan sebagai hash, kedaluwarsa, dan dikonsumsi secara atomik melalui POST. GET tidak mengaktifkan akun. Limiter masih per proses; pengiriman ulang dan audit persetujuan belum tersedia.
- Persetujuan/penolakan akun yang ada melakukan perubahan bersyarat pada status pending; notifikasi dan audit masih operasi terpisah, bukan transaksi atomik dengan perubahan akun.
- Sebelum reset: identifikasi target database, buat backup, uji pemulihan secara terisolasi, tentukan lingkup penghapusan, dan dapatkan konfirmasi eksplisit. Jangan jalankan reset pada database yang belum dipastikan.
- Paket Render Free ditujukan untuk pengujian, dapat tidur setelah tidak aktif, dan filesystem bersifat sementara. Periksa batas dan biaya terkini sebelum memilih paket atau mengaktifkan metode pembayaran.
- Jangan ubah DNS aktif sebelum mencatat konfigurasi saat ini dan memperoleh persetujuan.
