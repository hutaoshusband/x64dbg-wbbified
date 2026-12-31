#pragma once

#include <QHash>
#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <QString>
#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

class QWidget;
class QAction;

// In-process HTTP control endpoint for AI agents. It runs inside the GUI
// process, so it can inspect and drive the real Qt widget/action tree across
// integrity levels (the bridge talks to it over loopback with a per-process
// bearer token).
class AgentServer : public QObject
{
public:
    static AgentServer& instance();

    void start();

private:
    AgentServer() = default;
    ~AgentServer() override;

    void acceptLoop();
    void handleClient(unsigned long long clientSocket);
    QJsonObject dispatchRpc(const QString& method, const QJsonObject& params);
    QJsonObject invokeRpcOnMainThread(const QString& method, const QJsonObject& params);

    void writeRegistryFile();

    // Object identity maps (main thread only).
    QString idFor(QObject* object, QChar prefix) const;
    QObject* resolveId(const QString& id) const;

    // Discovery / inspection methods.
    QJsonObject serverInfo();
    QJsonObject windowsList(const QJsonObject& params);
    QJsonObject windowAction(QWidget* window, bool close);
    QJsonArray actionsList(const QJsonObject& params, int& totalOut);
    QJsonObject actionInvoke(const QJsonObject& params);
    QJsonObject actionSetChecked(const QJsonObject& params);
    QJsonArray widgetsList(const QJsonObject& params, int& totalOut);
    QJsonObject widgetInvoke(const QJsonObject& params);
    QJsonObject widgetSetValue(const QJsonObject& params);
    QJsonObject widgetListItems(const QJsonObject& params);
    QJsonObject pluginsList();
    QJsonObject appExit();

    QWidget* resolveWindow(const QJsonObject& params, QString& error) const;
    QWidget* resolveWidget(const QJsonObject& params, QString& error) const;
    QAction* resolveAction(const QJsonObject& params, QString& error, QString& ambiguous) const;

    QJsonObject widgetToJson(QWidget* widget, QWidget* top, const QString& windowId, const QString& parentId) const;
    QJsonObject windowToJson(QWidget* widget) const;

    struct ActionRecord
    {
        QPointer<QAction> action;
        QStringList fullPaths;
        QStringList menuPaths;
        bool isMenu = false;
    };
    QHash<QAction*, ActionRecord> collectActions() const;

    QString token_;
    int port_ = 0;
    unsigned long long pid_ = 0;
    QString creationTime_;
    QString registryPath_;
    QString startedAt_;
    std::atomic<bool> running_{false};
    unsigned long long listenSocket_ = ~0ULL;
    std::thread acceptThread_;

    mutable QHash<QString, QPointer<QObject>> objectsById_;
    mutable quint64 nextId_ = 1;
};
