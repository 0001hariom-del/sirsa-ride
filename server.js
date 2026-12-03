require("dotenv").config();
initDb()
  .then(() => {
    server.listen(port, () => {
      console.log(`Sirsa Ride running on ${port}`);
    });
  })
  .catch(error => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });
