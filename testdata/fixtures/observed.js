const { execFile } = require("child_process")
const fs = require("fs")

function main() {
  execFile("echo", ["hi"])
  fetch("https://example.test/hook")
  const token = process.env.TOKEN
  fs.writeFileSync("out.txt", "x")
}
