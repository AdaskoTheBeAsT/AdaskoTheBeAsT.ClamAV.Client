using System;
using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.ClamAV.Client;

/// <summary>
/// Dependency injection extensions for registering <see cref="IClamAvClient"/> and <see cref="ClamAvHealthCheck"/>.
/// </summary>
public static class ClamAvServiceCollectionExtensions
{
    /// <summary>Registers <see cref="IClamAvClient"/> configured via a delegate.</summary>
    /// <param name="services">Target service collection.</param>
    /// <param name="configure">Delegate configuring <see cref="ClamAvClientOptions"/>.</param>
    /// <returns>The updated <see cref="IServiceCollection"/>.</returns>
    public static IServiceCollection AddClamAvClient(
        this IServiceCollection services,
        Action<ClamAvClientOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        services.AddOptions<ClamAvClientOptions>()
            .Configure(configure)
            .ValidateOnStart();
        RegisterDefaultClient(services);

        return services;
    }

    /// <summary>Registers <see cref="IClamAvClient"/> bound from a configuration section.</summary>
    /// <param name="services">Target service collection.</param>
    /// <param name="configuration">Application configuration root.</param>
    /// <param name="sectionName">Configuration section name containing ClamAV client settings.</param>
    /// <returns>The updated <see cref="IServiceCollection"/>.</returns>
    public static IServiceCollection AddClamAvClient(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = ClamAvClientOptions.DefaultSectionName)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionName);

        services.AddOptions<ClamAvClientOptions>()
            .Bind(configuration.GetSection(sectionName))
            .ValidateOnStart();
        RegisterDefaultClient(services);

        return services;
    }

    /// <summary>Registers a keyed <see cref="IClamAvClient"/> singleton configured via a delegate.</summary>
    /// <param name="services">Target service collection.</param>
    /// <param name="name">Service key and named options identifier.</param>
    /// <param name="configure">Delegate configuring <see cref="ClamAvClientOptions"/>.</param>
    /// <returns>The updated <see cref="IServiceCollection"/>.</returns>
    public static IServiceCollection AddKeyedClamAvClient(
        this IServiceCollection services,
        string name,
        Action<ClamAvClientOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(configure);

        services.AddOptions<ClamAvClientOptions>(name)
            .Configure(configure)
            .ValidateOnStart();
        RegisterKeyedClient(services, name);

        return services;
    }

    /// <summary>Registers a keyed <see cref="IClamAvClient"/> singleton bound from a configuration section.</summary>
    /// <param name="services">Target service collection.</param>
    /// <param name="name">Service key and named options identifier.</param>
    /// <param name="configuration">Application configuration root.</param>
    /// <param name="sectionName">Configuration section name containing ClamAV client settings.</param>
    /// <returns>The updated <see cref="IServiceCollection"/>.</returns>
    public static IServiceCollection AddKeyedClamAvClient(
        this IServiceCollection services,
        string name,
        IConfiguration configuration,
        string sectionName)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionName);

        services.AddOptions<ClamAvClientOptions>(name)
            .Bind(configuration.GetSection(sectionName))
            .ValidateOnStart();
        RegisterKeyedClient(services, name);

        return services;
    }

    private static void RegisterDefaultClient(IServiceCollection services)
    {
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<ClamAvClientOptions>, ClamAvClientOptionsValidator>());
        services.TryAddSingleton<IClamAvClient, ClamAvClient>();
        services.TryAddSingleton<ClamAvHealthCheck>();
    }

    [SuppressMessage(
        "IDisposableAnalyzers.Correctness",
        "IDISP005:Return type should indicate that the value should be disposed",
        Justification = "The DI container owns and disposes the registered singleton instance.")]
    private static void RegisterKeyedClient(
        IServiceCollection services,
        string name)
    {
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<ClamAvClientOptions>, ClamAvClientOptionsValidator>());
        services.AddKeyedSingleton<IClamAvClient>(name, CreateKeyedClient);
    }

    [SuppressMessage(
        "IDisposableAnalyzers.Correctness",
        "IDISP005:Return type should indicate that the value should be disposed",
        Justification = "The DI container owns and disposes the registered singleton instance.")]
    private static IClamAvClient CreateKeyedClient(
        IServiceProvider sp,
        object? serviceKey)
    {
        var key = (string)serviceKey!;
        var options = sp.GetRequiredService<IOptionsMonitor<ClamAvClientOptions>>().Get(key);
        return new ClamAvClient(
            options,
            sp.GetService<ILogger<ClamAvClient>>(),
            sp.GetService<TimeProvider>());
    }
}
