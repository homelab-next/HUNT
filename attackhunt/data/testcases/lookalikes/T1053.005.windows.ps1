# Look-alike of T1053.005 on Windows: what a software updater does when it registers its own task. NOT YET RUN.
# It registers one disabled daily task for a program that need not exist, then removes it. The task is never started,
# nothing is downloaded and nothing else is changed. It stops without touching anything if the name is taken.
# Run it on the lab machine in the same kind of session as the attack tests.
$ErrorActionPreference = 'Stop'
$name = 'ExampleVendor Update Check'

if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
    throw "a task named '$name' is already there: nothing was changed"
}

$action = New-ScheduledTaskAction -Execute "$env:ProgramFiles\ExampleVendor\Updater\update-check.exe" -Argument '/check'
$trigger = New-ScheduledTaskTrigger -Daily -At '03:00'
$settings = New-ScheduledTaskSettingsSet -Disable

Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $settings `
    -Description 'Looks for an update of an example product.' | Out-Null
# cleanup
Unregister-ScheduledTask -TaskName $name -Confirm:$false
