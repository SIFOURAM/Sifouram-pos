# Deployment backend ke Render

Dokumen ini untuk deployment pengujian. Jangan gunakan Render Free sebagai produksi kasir tanpa menyetujui keterbatasan tidur saat idle dan filesystem sementara.

## Pengaturan layanan

- Root Directory: `backend`
- Environment: Python
- Build Command: `pip install -r requirements.txt`
- Start Command: `uvicorn server:app --host 0.0.0.0 --port $PORT`
- Health Check Path: `/api/health/ready`
- Deploy hanya dari commit/artefak yang sudah ditinjau. Worktree saat ini masih memiliki perubahan lokal dan file untracked.

## Environment wajib

`MONGO_URL`, `DB_NAME`, `JWT_SECRET`, `CORS_ORIGINS`.

Untuk bootstrap Owner baru sekali pakai, tambahkan variabel `BOOTSTRAP_OWNER_*`, `RESEND_API_KEY`, `BOOTSTRAP_EMAIL_FROM`, dan `BOOTSTRAP_PUBLIC_ORIGIN` sebagaimana dijelaskan dalam `BOOTSTRAP_EMAIL.md`. Setelah startup mengirim email, nonaktifkan `BOOTSTRAP_OWNER` dan hapus kredensial bootstrap sebelum restart.

## Pemeriksaan sebelum deploy

1. MongoDB tujuan adalah database yang benar, mendukung replica set/transaksi, dan bukan database produksi yang belum dibackup.
2. `CORS_ORIGINS` berisi origin saja, tanpa path atau wildcard.
3. Domain pengirim Resend sudah diverifikasi dan SPF/DKIM/DMARC disiapkan.
4. Tidak ada `.env`, API key, password, PIN, atau URL MongoDB berkredensial dalam commit.
5. Uji `/api/health/ready`, login, bootstrap Owner, tautan email, dan fitur transaksi dari environment pengujian.
6. Jangan mengubah DNS `sifouram.my.id` sebelum target layanan dan rollback dicatat.
