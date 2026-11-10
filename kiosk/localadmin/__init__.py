"""Local admin tool on the station (task T-14).

Runs elevated (Administrators). Shows the station state and changes the kiosk
exit password: the current password is required, the service hashes the new
one and syncs it to the server (the newest change wins). It talks only to the
service pipe; the pipe refuses change_exit_password from non-admin callers.
"""
