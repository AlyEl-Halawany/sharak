using Sharak;
using Sharak.Data;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<SharakOptions>(builder.Configuration.GetSection("Sharak"));
builder.Services.AddSingleton<Database>();

var app = builder.Build();

app.Services.GetRequiredService<Database>().Initialize();

app.MapGet("/api/health", (Database db) => Results.Json(new
{
    status = "ok",
    database = db.FilePath,
    at = DateTimeOffset.UtcNow
}));

app.Run();

public partial class Program;
