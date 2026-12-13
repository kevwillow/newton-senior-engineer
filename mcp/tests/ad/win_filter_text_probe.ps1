# ConvertTo-NewtonFilterText on real Windows PowerShell 5.1.
#
# Read-only: no directory call, no file written.  Run on a lab DC with the
# function prepended, for example from the repo root:
#   { sed -n '/^function ConvertTo-NewtonFilterText {/,/^}/p' mcp/newton_mcp/ad/collector/write.ps1;
#     cat mcp/tests/ad/win_filter_text_probe.ps1; } > /tmp/probe.ps1
#   WINRUN_JUMP=<lab jump host> lab/ad/winrun.sh <DC address> /tmp/probe.ps1
# It prints one line per case and a summary line with the host, the
# PowerShell version and the pass and fail counts.
#
# ASCII only (5.1 reads a .ps1 with no BOM in the ANSI code page): the
# non-ASCII inputs are built from their code points.

$cases = @(
    @('abc', 'abc'),
    @('a*b(c)\', 'a\2Ab\28c\29\5C'),
    @([string][char]0x00E9, '\C3\A9'),
    @([string][char]0x20AC, '\E2\82\AC'),
    @(('a' + [char]9 + 'b'), 'a\09b'),
    @([string][char]0, '\00'),
    @([string][char]0x7F, '\7F'),
    @('newton-ops (lab)', 'newton-ops \28lab\29'),
    @('', ''),
    @('*()\', '\2A\28\29\5C'),
    @([char]::ConvertFromUtf32(0x1F600), '\F0\9F\98\80')
)
$pass = 0
$fail = 0
foreach ($case in $cases) {
    $out = @(ConvertTo-NewtonFilterText $case[0])
    # the output-leak trap: exactly one string comes back
    $ok = ($out.Count -eq 1) -and ($out[0] -is [string]) -and ($out[0] -ceq $case[1])
    if ($ok) { $pass++ } else { $fail++ }
    $got = ($out | ForEach-Object { [string]$_ }) -join '|'
    'case ' + $case[1] + ' -> ' + $got + ' count=' + $out.Count + ' ' + $(if ($ok) { 'PASS' } else { 'FAIL' })
}
'SUMMARY host=' + $env:COMPUTERNAME + ' ps=' + $PSVersionTable.PSVersion.ToString() + ' passed=' + $pass + ' failed=' + $fail
