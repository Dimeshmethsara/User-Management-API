using System.Collections.Concurrent;
using System.Net.Mail;
using System.Diagnostics;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

var users = new ConcurrentDictionary<int, User>();
var nextId = 0;

app.UseMiddleware<ErrorHandlingMiddleware>();
app.UseMiddleware<TokenAuthenticationMiddleware>();
app.UseMiddleware<RequestResponseLoggingMiddleware>();

if (app.Environment.IsDevelopment())
{
	app.UseSwagger();
	app.UseSwaggerUI();
}

app.MapGet("/users", () => Results.Ok(users.Values.ToArray()));

app.MapGet("/users/{id:int}", (int id) =>
{
	if (id <= 0)
	{
		return Results.BadRequest(new { message = "Id must be greater than 0." });
	}

	return users.TryGetValue(id, out var user)
		? Results.Ok(user)
		: Results.NotFound(new { message = $"User with id {id} was not found." });
});

app.MapPost("/users", (CreateUserRequest request) =>
{
	var errors = ValidateUserRequest(request.FullName, request.Email, request.Department);
	if (errors.Count > 0)
	{
		return Results.ValidationProblem(errors);
	}

	var id = Interlocked.Increment(ref nextId);
	var user = new User(id, request.FullName!.Trim(), request.Email!.Trim(), request.Department!.Trim());
	users[id] = user;

	return Results.Created($"/users/{id}", user);
});

app.MapPut("/users/{id:int}", (int id, UpdateUserRequest request) =>
{
	if (id <= 0)
	{
		return Results.BadRequest(new { message = "Id must be greater than 0." });
	}

	var errors = ValidateUserRequest(request.FullName, request.Email, request.Department);
	if (errors.Count > 0)
	{
		return Results.ValidationProblem(errors);
	}

	if (!users.TryGetValue(id, out var existingUser))
	{
		return Results.NotFound(new { message = $"User with id {id} was not found." });
	}

	var updatedUser = existingUser with
	{
		FullName = request.FullName!.Trim(),
		Email = request.Email!.Trim(),
		Department = request.Department!.Trim()
	};

	users[id] = updatedUser;
	return Results.Ok(updatedUser);
});

app.MapDelete("/users/{id:int}", (int id) =>
{
	if (id <= 0)
	{
		return Results.BadRequest(new { message = "Id must be greater than 0." });
	}

	if (!users.TryRemove(id, out _))
	{
		return Results.NotFound(new { message = $"User with id {id} was not found." });
	}

	return Results.NoContent();
});

app.MapGet("/simulate-error", (HttpContext _) => throw new InvalidOperationException("Simulated exception."));

app.Run();

static Dictionary<string, string[]> ValidateUserRequest(string? fullName, string? email, string? department)
{
	var errors = new Dictionary<string, string[]>();

	if (string.IsNullOrWhiteSpace(fullName))
	{
		errors["fullName"] = ["Full name is required."];
	}

	if (string.IsNullOrWhiteSpace(email))
	{
		errors["email"] = ["Email is required."];
	}
	else if (!IsValidEmail(email))
	{
		errors["email"] = ["Email format is invalid."];
	}

	if (string.IsNullOrWhiteSpace(department))
	{
		errors["department"] = ["Department is required."];
	}

	return errors;
}

static bool IsValidEmail(string email)
{
	try
	{
		_ = new MailAddress(email);
		return true;
	}
	catch
	{
		return false;
	}
}

record User(int Id, string FullName, string Email, string Department);

record CreateUserRequest(string? FullName, string? Email, string? Department);

record UpdateUserRequest(string? FullName, string? Email, string? Department);

sealed class RequestResponseLoggingMiddleware
{
	private readonly RequestDelegate _next;
	private readonly ILogger<RequestResponseLoggingMiddleware> _logger;

	public RequestResponseLoggingMiddleware(RequestDelegate next, ILogger<RequestResponseLoggingMiddleware> logger)
	{
		_next = next;
		_logger = logger;
	}

	public async Task InvokeAsync(HttpContext context)
	{
		var stopwatch = Stopwatch.StartNew();
		await _next(context);
		stopwatch.Stop();

		_logger.LogInformation(
			"{Method} {Path} responded {StatusCode} in {ElapsedMs} ms",
			context.Request.Method,
			context.Request.Path,
			context.Response.StatusCode,
			stopwatch.ElapsedMilliseconds);
	}
}

sealed class ErrorHandlingMiddleware
{
	private readonly RequestDelegate _next;
	private readonly ILogger<ErrorHandlingMiddleware> _logger;

	public ErrorHandlingMiddleware(RequestDelegate next, ILogger<ErrorHandlingMiddleware> logger)
	{
		_next = next;
		_logger = logger;
	}

	public async Task InvokeAsync(HttpContext context)
	{
		try
		{
			await _next(context);
		}
		catch (Exception ex)
		{
			_logger.LogError(ex, "Unhandled exception for {Method} {Path}", context.Request.Method, context.Request.Path);

			if (!context.Response.HasStarted)
			{
				context.Response.Clear();
				context.Response.StatusCode = StatusCodes.Status500InternalServerError;
				context.Response.ContentType = "application/json";
				await context.Response.WriteAsync(JsonSerializer.Serialize(new { error = "Internal server error." }));
			}
		}
	}
}

sealed class TokenAuthenticationMiddleware
{
	private readonly RequestDelegate _next;
	private readonly ILogger<TokenAuthenticationMiddleware> _logger;
	private readonly string _expectedToken;

	public TokenAuthenticationMiddleware(RequestDelegate next, ILogger<TokenAuthenticationMiddleware> logger, IConfiguration configuration)
	{
		_next = next;
		_logger = logger;
		_expectedToken = configuration["Auth:Token"] ?? "techhive-internal-token";
	}

	public async Task InvokeAsync(HttpContext context)
	{
		if (IsPublicPath(context.Request.Path))
		{
			await _next(context);
			return;
		}

		if (!TryReadBearerToken(context.Request.Headers.Authorization, out var providedToken) || providedToken != _expectedToken)
		{
			_logger.LogWarning("Unauthorized request for {Method} {Path}", context.Request.Method, context.Request.Path);
			context.Response.StatusCode = StatusCodes.Status401Unauthorized;
			context.Response.ContentType = "application/json";
			await context.Response.WriteAsync(JsonSerializer.Serialize(new { error = "Unauthorized." }));
			return;
		}

		await _next(context);
	}

	private static bool IsPublicPath(PathString path)
	{
		return path.StartsWithSegments("/swagger", StringComparison.OrdinalIgnoreCase)
			|| path.Equals("/favicon.ico", StringComparison.OrdinalIgnoreCase);
	}

	private static bool TryReadBearerToken(string? authorizationHeader, out string token)
	{
		token = string.Empty;
		if (string.IsNullOrWhiteSpace(authorizationHeader))
		{
			return false;
		}

		const string prefix = "Bearer ";
		if (!authorizationHeader.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
		{
			return false;
		}

		token = authorizationHeader[prefix.Length..].Trim();
		return !string.IsNullOrWhiteSpace(token);
	}
}
