"""Forgot the web password? Run this on the server. The next visit shows the first-run page again.
  sudo -u mkint /opt/mkint/.venv/bin/python /opt/mkint/app/reset_admin.py"""
import store

store.init()
c = store.conn()
c.execute("delete from kv where k in ('admin_user', 'admin_hash', 'secret')")
c.commit(); c.close()
print("Web login reset. Open the site: it will ask you to create a new account.")
print("The setup code appears in the service log: sudo journalctl -u mkint | grep 'setup code'")
