package main

func h(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	// ruleid: go-sql-injection
	db.Query(fmt.Sprintf("SELECT * FROM u WHERE n = '%s'", name))
	// ok: go-sql-injection
	db.Query("SELECT * FROM u WHERE n = $1", name)
	// ruleid: go-command-injection
	exec.Command("sh", "-c", "ping "+name)
	// ok: go-command-injection
	exec.Command("ping", name)
	// ruleid: go-path-traversal
	os.ReadFile("/data/" + name)
	// ok: go-path-traversal
	os.ReadFile("/data/" + filepath.Base(name))
	// ruleid: go-tls-verification-off
	_ = &tls.Config{InsecureSkipVerify: true}
	// ok: go-tls-verification-off
	_ = &tls.Config{MinVersion: tls.VersionTLS12}
}

func g(c *gin.Context) {
	// ruleid: go-sql-injection
	db.Exec("DELETE FROM u WHERE id = " + c.Param("id"))
}
