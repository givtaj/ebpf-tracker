-- Prints the words and buttons of a program's windows, and presses one button if it is named.
--   osascript dialog.applescript PROCESS [BUTTON]
on run argv
  set wanted to ""
  if (count of argv) > 1 then set wanted to item 2 of argv
  set output to ""
  tell application "System Events"
    if not (exists process (item 1 of argv)) then return "(no window of " & item 1 of argv & ")"
    tell process (item 1 of argv)
      repeat with w in windows
        repeat with e in (entire contents of w)
          try
            set r to role of e
            if r is "AXStaticText" then set output to output & "text: " & (value of e as text) & linefeed
            if r is "AXButton" then
              set n to name of e as text
              set output to output & "button: " & n & linefeed
              if wanted is not "" and n is wanted then
                click e
                return output & "pressed: " & wanted
              end if
            end if
          end try
        end repeat
      end repeat
    end tell
  end tell
  if output is "" then return "(no words in a window of " & item 1 of argv & ")"
  return output
end run
