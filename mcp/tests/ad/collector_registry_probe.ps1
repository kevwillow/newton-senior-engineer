# The probe of the registry settings of the Windows collector.
#
# The collector refuses to be dot-sourced and runs a whole directory scan
# when it is run, so the probe parses it and defines only its functions and
# its script-scope settings.  It then reads the settings with
# Get-RegistrySettings and writes the section as one JSON object on stdout.
#
#     pwsh -NoProfile -NonInteractive -File collector_registry_probe.ps1 <collector.ps1>

param(
    [Parameter(Mandatory = $true)][string]$CollectorPath
)

Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'

# One script-scope setting of the collector is the deadline of its run.
$deadlineUtc = [DateTime]::UtcNow.AddSeconds(60)

$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($CollectorPath, [ref]$tokens, [ref]$errors)
if (@($errors).Count -ne 0) {
    [Console]::Error.WriteLine('the collector does not parse')
    exit 3
}
foreach ($statement in $ast.EndBlock.Statements) {
    $isFunction = $statement -is [System.Management.Automation.Language.FunctionDefinitionAst]
    $isSetting = ($statement -is [System.Management.Automation.Language.AssignmentStatementAst]) -and
        ($statement.Left.Extent.Text -like '$script:*')
    if ($isFunction -or $isSetting) {
        . ([scriptblock]::Create($statement.Extent.Text))
    }
}

$security = [System.Security.SecurityException]::new('refused')
$classify = [ordered]@{
    security = Get-RegistryReadFailure $security
    unauthorized = Get-RegistryReadFailure ([System.UnauthorizedAccessException]::new('refused'))
    wrapped_security = Get-RegistryReadFailure ([System.Management.Automation.MethodInvocationException]::new('call', $security))
    wrapped_twice = Get-RegistryReadFailure ([System.Management.Automation.MethodInvocationException]::new('call', [System.Reflection.TargetInvocationException]::new($security)))
    io = Get-RegistryReadFailure ([System.IO.IOException]::new('bad value'))
    wrapped_io = Get-RegistryReadFailure ([System.Management.Automation.MethodInvocationException]::new('call', [System.IO.IOException]::new('bad value')))
}
$out = [ordered]@{ settings = Get-RegistrySettings; classify = $classify }
[Console]::Out.Write(($out | ConvertTo-Json -Depth 12 -Compress) + "`n")
exit 0
