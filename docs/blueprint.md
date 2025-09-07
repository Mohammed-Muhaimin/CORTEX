# **App Name**: Cortex

## Core Features:

- Input Text Analysis: Allows users to input unstructured text for cybersecurity threat analysis.
- AI Attack Narrative Generation: Generates a narrative summary of the detected cyber attack, providing context and explanation using an AI tool.
- MITRE ATT&CK Techniques Identification: Identifies and lists the MITRE ATT&CK techniques present in the provided text.
- Recommended Defenses (D3FEND): Suggests D3FEND defenses applicable to the identified threats.
- Indicators of Compromise (IoCs) Extraction: Extracts and displays key Indicators of Compromise (IoCs) with type and VirusTotal score.
- Loading State Management: Implements a loading state while analysis is in progress, disabling the 'Analyze' button and showing a spinner.
- Error Handling and Display: Manages and displays error messages to the user in case of analysis failures.

## Style Guidelines:

- Primary color: Dark teal (#23395B), creating a sophisticated and secure feel, taken from the image.
- Background color: Very dark grayish-blue (#1f2734), almost black, creating a professional dark theme similar to the reference image.
- Accent color: A vibrant teal/cyan (#20df92) for interactive elements and key information highlights, mirroring the 'Analyze' button and highlights in the image.
- Body and headline font: 'Inter' sans-serif for a modern, objective feel, used in both headlines and body.
- Use simple, clear, and outlined icons from lucide-react to represent different analysis aspects and IoC types, following the style in the reference image.
- Clean, single-page dashboard layout with clear sections for input, analysis results, and IoC table, closely resembling the arrangement in the provided image.
- Subtle loading spinner animation during analysis, using the accent teal color.