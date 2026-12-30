// Prints the words in a picture:  swift words.swift PICTURE
import Foundation
import Vision

let request = VNRecognizeTextRequest()
request.recognitionLevel = .accurate
request.usesLanguageCorrection = false
try VNImageRequestHandler(url: URL(fileURLWithPath: CommandLine.arguments[1])).perform([request])
for line in request.results ?? [] {
    if let best = line.topCandidates(1).first { print(best.string) }
}
