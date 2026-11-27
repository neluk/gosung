package main

import (
    "database/sql"
    "fmt"

    _ "github.com/mattn/go-sqlite3"
    "gopkg.in/yaml.v3"
)

func main() {
    db, err := sql.Open("sqlite3", ":memory:")
    if err != nil {
        panic(err)
    }
    defer db.Close()

    if err := db.Ping(); err != nil {
        panic(err)
    }
    fmt.Println("PASS: SQLite")

    var policy map[string]int
    if err := yaml.Unmarshal(
        []byte("daily_minutes: 60"), &policy,
    ); err != nil {
        panic(err)
    }
    fmt.Println("PASS: YAML", policy)
}
