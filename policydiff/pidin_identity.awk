# Verify the QNX pidin process type and users tables for one live PID.
$1 == "pid" {
    section = ""
    if (NF == 3 && $2 == "type" && $3 == "name") {
        type_headers++
        section = "type"
    }
    if (NF == 9 && $2 == "name" && $3 == "uid" && $4 == "gid" &&
        $5 == "euid" && $6 == "egid" && $7 == "suid" && $8 == "sgid" && $9 == "grouplist") {
        user_headers++
        section = "users"
    }
    next
}
NF && section == "type" {
    type_rows++
    type_ok = NF == 3 && ("p" $1) == ("p" pid) && $2 == security_type
}
NF && section == "users" {
    user_rows++
    users_ok = NF >= 8 && ("p" $1) == ("p" pid) &&
        ("u" $3) == ("u" uid) && ("g" $4) == ("g" gid) &&
        ("u" $5) == ("u" uid) && ("g" $6) == ("g" gid)
    for (field = 3; field <= 8; field++)
        if ($field !~ /^[0-9]+$/)
            users_ok = 0
}
END { exit !(type_headers == 1 && user_headers == 1 && type_rows == 1 && user_rows == 1 && type_ok && users_ok) }
