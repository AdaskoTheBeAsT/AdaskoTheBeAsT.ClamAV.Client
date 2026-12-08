using System;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.ClamAV.Client;

internal sealed class ClamAvClientOptionsValidator : IValidateOptions<ClamAvClientOptions>
{
    public ValidateOptionsResult Validate(
        string? name,
        ClamAvClientOptions options)
    {
        if (options is null)
        {
            return ValidateOptionsResult.Fail("ClamAvClientOptions cannot be null.");
        }

        try
        {
            options.Validate();
            return ValidateOptionsResult.Success;
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            return ValidateOptionsResult.Fail(ex.Message);
        }
    }
}
