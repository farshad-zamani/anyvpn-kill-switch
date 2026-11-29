// Package autostart describes the scheduled task that starts the program with
// Windows. A task is needed because the program runs with Administrator rights:
// Windows does not start such programs from the ordinary startup list.
package autostart

import (
	"encoding/binary"
	"strings"
	"unicode/utf16"
)

// TaskName is the name of the task in the Windows Task Scheduler.
const TaskName = "AnyVPN Kill Switch"

// Arguments is how the task starts the program: protected and closed until an
// accepted address is seen.
const Arguments = "daemon --boot"

// The defaults of Task Scheduler would not start the task on battery power and
// would end it after three days, so every such setting is written out.
const template = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts AnyVPN Kill Switch in the system tray when you sign in, so that the Internet is protected from the start.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <GroupId>S-1-5-32-544</GroupId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>@COMMAND@</Command>
      <Arguments>@ARGUMENTS@</Arguments>
    </Exec>
  </Actions>
</Task>
`

var escape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")

// XML is the task definition that starts the program at exe.
func XML(exe string) string {
	return strings.NewReplacer("@COMMAND@", escape.Replace(exe), "@ARGUMENTS@", Arguments).Replace(template)
}

// File is XML encoded the way schtasks reads it: UTF-16 with a byte order mark.
func File(exe string) []byte {
	units := utf16.Encode([]rune(strings.ReplaceAll(XML(exe), "\n", "\r\n")))
	out := []byte{0xFF, 0xFE}
	for _, u := range units {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

// Starts reports whether a task definition, as exported by schtasks, starts exe.
func Starts(definition, exe string) bool {
	return strings.Contains(strings.ToLower(definition), strings.ToLower("<Command>"+escape.Replace(exe)+"</Command>"))
}
