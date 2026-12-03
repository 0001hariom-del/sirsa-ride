app.get("/driver", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "driver.html"));
});
